#region Copyright and License
// Copyright 2010..2024 Alexander Reinert
// 
// This file is part of the ARSoft.Tools.Net - C# DNS client/server and SPF Library (https://github.com/alexreinert/ARSoft.Tools.Net)
// 
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// 
//   http://www.apache.org/licenses/LICENSE-2.0
// 
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
#endregion

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using CommunityToolkit.HighPerformance.Buffers;

namespace ARSoft.Tools.Net.Dns;

public class HttpsClientTransport : IClientTransport, IValueTaskClientTransport
{
	private static readonly IPEndPoint _emptyEndPoint = new(IPAddress.None, 0);
	private static readonly MediaTypeHeaderValue _dnsMessageMediaType = new("application/dns-message");
	private static readonly MediaTypeWithQualityHeaderValue _dnsMessageAcceptHeader = new("application/dns-message");
	private readonly HttpClient _client;
	private readonly Uri _uri;

	public HttpsClientTransport(Uri uri)
		: this(uri, new HttpClient())
	{
	}

	public HttpsClientTransport(Uri uri, HttpMessageHandler messageHandler, bool disposeHandler = true)
		: this(uri, new HttpClient(messageHandler, disposeHandler))
	{
	}

	private HttpsClientTransport(Uri uri, HttpClient client)
	{
		_uri = uri;

		_client = client;
		_client.DefaultRequestVersion = HttpVersion.Version20;
		_client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrHigher;

		_client.DefaultRequestHeaders.Accept.Clear();
		_client.DefaultRequestHeaders.Accept.Add(_dnsMessageAcceptHeader);
	}

	public void Dispose()
	{
		_client.TryDispose();
	}

	public ushort MaximumAllowedQuerySize => ushort.MaxValue;

	public bool SupportsReliableTransfer => true;

	public bool SupportsMulticastTransfer => false;

	public bool SupportsPooledConnections => false;

	public Task<IClientConnection?> ConnectAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = default)
	{
		return Task.FromResult<IClientConnection?>(new HttpsClientConnection(this, _client, _uri));
	}

	ValueTask<IClientConnection?> IValueTaskClientTransport.ConnectValueTaskAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token)
		=> new(new HttpsClientConnection(this, _client, _uri));

	/// <summary>
	///   Gets connection from the pool
	/// </summary>
	/// <param name="endpointInfo">The endpoint of the connection</param>
	/// <param name="token"> The token to monitor cancellation requests </param>
	/// <returns>A pooled connection or null, if no connection to the specified endpoint exists in the pool</returns>
	Task<IClientConnection?> IClientTransport.GetPooledConnectionAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token)
	{
		throw new NotSupportedException();
	}

	ValueTask<IClientConnection?> IValueTaskClientTransport.GetPooledConnectionValueTaskAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token)
		=> throw new NotSupportedException();

	private class HttpsClientConnection : IClientConnection, IValueTaskClientConnection
	{
		private readonly HttpClient _client;
		private readonly Uri _uri;
		private DnsReceivedRawPackage? _receivedRawPackage;

		public IClientTransport Transport { get; }
		public bool IsFaulty { get; private set; } = true;

		public HttpsClientConnection(IClientTransport transport, HttpClient client, Uri uri)
		{
			Transport = transport;
			_client = client;
			_uri = uri;
		}

		public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = default)
			=> SendValueTaskAsync(package, token).AsTask();

		public async ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			var seg = package.ToArraySegment(false);
			var contentLen = Math.Min(package.Length, seg.Count);
			using var content = new ByteArrayContent(seg.Array!, seg.Offset, contentLen);
			content.Headers.ContentType = _dnsMessageMediaType;

			using var response = await _client.PostAsync(_uri, content, token);

			if (!response.IsSuccessStatusCode)
				return false;

			byte[]? buffer = null;
			try
			{
				int payloadLen;
				if (response.Content.Headers.ContentLength is > 0 and <= ushort.MaxValue)
				{
					var expectedLen = (int) response.Content.Headers.ContentLength.Value;
					buffer = ArrayPool<byte>.Shared.Rent(DnsRawPackage.LENGTH_HEADER_LENGTH + expectedLen);
					using var stream = await response.Content.ReadAsStreamAsync(token);
					var read = 0;
					while (read < expectedLen)
					{
						var chunk = await stream.ReadAsync(buffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH + read, expectedLen - read), token);
						if (chunk == 0)
							break;
						read += chunk;
					}

					payloadLen = read;
				}
				else
				{
					using var writer = new ArrayPoolBufferWriter<byte>(512);
					using var stream = await response.Content.ReadAsStreamAsync(token);
					while (true)
					{
						Memory<byte> mem = writer.GetMemory(512);
						int read = await stream.ReadAsync(mem, token);
						if (read == 0)
							break;

						writer.Advance(read);
					}

					payloadLen = writer.WrittenCount;
					buffer = ArrayPool<byte>.Shared.Rent(DnsRawPackage.LENGTH_HEADER_LENGTH + payloadLen);
					writer.WrittenSpan.CopyTo(buffer.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH));
				}

				BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) payloadLen);

				_receivedRawPackage?.ReturnPooledBuffer();
				_receivedRawPackage = new DnsReceivedRawPackage(buffer, payloadLen, _emptyEndPoint, _emptyEndPoint, isPooled: true);
				buffer = null;
				return true;
			}
			catch
			{
				if (buffer != null)
					ArrayPool<byte>.Shared.Return(buffer);
				throw;
			}
		}

		public Task<DnsReceivedRawPackage?> ReceiveAsync(DnsMessageIdentification identification, CancellationToken token = default)
			=> ReceiveValueTaskAsync(identification, token).AsTask();

		public ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(DnsMessageIdentification identification, CancellationToken token = default)
		{
			try
			{
				return new ValueTask<DnsReceivedRawPackage?>(_receivedRawPackage);
			}
			finally
			{
				_receivedRawPackage = null;
				MarkFaulty();
			}
		}

		void IClientConnection.RestartIdleTimeout(TimeSpan? timeout) { }

		public void MarkFaulty()
		{
			IsFaulty = true;
		}

		void IDisposable.Dispose()
		{
			_receivedRawPackage?.ReturnPooledBuffer();
			_receivedRawPackage = null;
		}
	}
}