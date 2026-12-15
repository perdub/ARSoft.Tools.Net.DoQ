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
using System.Net.Sockets;

namespace ARSoft.Tools.Net.Dns;

public abstract class TcpClientTransportBase<TTransport> : PipelinedClientTransportBase
	where TTransport : TcpClientTransportBase<TTransport>
{
	private readonly int _port;

	/// <summary>
	///   The maximum allowed size of queries in bytes
	/// </summary>
	public override ushort MaximumAllowedQuerySize => UInt16.MaxValue;

	/// <summary>
	///   Creates a new instance of the TcpClientTransport
	/// </summary>
	/// <param name="port">The port to be used</param>
	protected TcpClientTransportBase(int port)
		: base(port)
	{
		_port = port;
	}

	protected abstract Task<Stream?> GetStreamAsync(TcpClient client, CancellationToken token);

	protected override async Task<IPipelineableClientConnection?> ConnectInternalAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token)
	{
		var client = new TcpClient(endpointInfo.DestinationAddress.AddressFamily)
		{
			ReceiveTimeout = queryTimeout,
			SendTimeout = queryTimeout
		};

		try
		{
			if (!await client.TryConnectAsync(endpointInfo.DestinationAddress, _port, queryTimeout, token))
			{
				return null;
			}

			var stream = await GetStreamAsync(client, token);

			return stream == null ? null : new TcpClientConnection(this, (IPEndPoint) client.Client.RemoteEndPoint!, (IPEndPoint) client.Client.LocalEndPoint!, client, stream);
		}
		catch
		{
			return null;
		}
	}

	private class TcpClientConnection : IPipelineableClientConnection, IValueTaskPipelineableClientConnection
	{
		private readonly TcpClientTransportBase<TTransport> _transport;

		private readonly IPEndPoint _destinationEndPoint;
		private readonly IPEndPoint _localEndPoint;
		private readonly TcpClient _client;
		private readonly Stream _stream;
		private readonly byte[] _lengthBuffer = new byte[DnsRawPackage.LENGTH_HEADER_LENGTH];

		public TcpClientConnection(TcpClientTransportBase<TTransport> transport, IPEndPoint destinationEndPoint, IPEndPoint localEndPoint, TcpClient client, Stream stream)
		{
			_transport = transport;
			_destinationEndPoint = destinationEndPoint;
			_localEndPoint = localEndPoint;
			_client = client;
			_stream = stream;
		}

		public IClientTransport Transport => _transport;

		public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = new())
			=> SendValueTaskAsync(package, token).AsTask();

		public async ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			if (package.Length > 0)
			{
				try
				{
					await _stream.WriteAsync(package.FramedMemory, token);
				}
				catch
				{
					return false;
				}
			}

			return true;
		}

		public Task<DnsReceivedRawPackage?> ReceiveAsync(CancellationToken token = new())
			=> ReceiveSingleValueTaskAsync(token).AsTask();

		public async ValueTask<DnsReceivedRawPackage?> ReceiveSingleValueTaskAsync(CancellationToken token = default)
		{
			byte[]? buffer = null;

			try
			{
				if (!await TryReadAsync(_lengthBuffer.AsMemory(), token))
				{
					MarkFaulty();
					return null;
				}

				int length = BinaryPrimitives.ReadUInt16BigEndian(_lengthBuffer);

				buffer = ArrayPool<byte>.Shared.Rent(length + DnsRawPackage.LENGTH_HEADER_LENGTH);
				BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) length);

				if (!await TryReadAsync(buffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH, length), token))
				{
					ArrayPool<byte>.Shared.Return(buffer);
					MarkFaulty();
					return null;
				}

				return new DnsReceivedRawPackage(buffer, length, _destinationEndPoint, _localEndPoint, isPooled: true);
			}
			catch
			{
				if (buffer != null)
					ArrayPool<byte>.Shared.Return(buffer);
				MarkFaulty();
				return null;
			}
		}

		private async ValueTask<bool> TryReadAsync(Memory<byte> buffer, CancellationToken token)
		{
			var readBytes = 0;

			while (readBytes < buffer.Length)
			{
				if (token.IsCancellationRequested || !_client.IsConnected())
					return false;

				try
				{
					var chunk = await _stream.ReadAsync(buffer.Slice(readBytes), token);
					if (chunk == 0)
						return false;

					readBytes += chunk;
				}
				catch
				{
					return false;
				}
			}

			return true;
		}

		public Task<DnsReceivedRawPackage?> ReceiveAsync(DnsMessageIdentification identification, CancellationToken token)
			=> ReceiveValueTaskAsync(identification, token).AsTask();

		public async ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(DnsMessageIdentification identification, CancellationToken token = default)
		{
			DnsReceivedRawPackage? package;
			while ((package = await ReceiveSingleValueTaskAsync(token)) != null)
			{
				try
				{
					if (package.MessageIdentification.Equals(identification))
						return package;
				}
				catch
				{
					package.ReturnPooledBuffer();
					MarkFaulty();
					return null;
				}

				package.ReturnPooledBuffer();
			}

			return null;
		}

		public void RestartIdleTimeout(TimeSpan? timeout)
		{
			// do nothing, is implemented in PipelinedClientConnection
		}

		public bool IsAlive => !IsFaulty && _client.IsConnected();

		public bool IsFaulty { get; private set; }

		public void MarkFaulty()
		{
			IsFaulty = true;
		}

		public void Dispose()
		{
			MarkFaulty();
			_stream.TryDispose();
			_client.TryDispose();
		}
	}
}