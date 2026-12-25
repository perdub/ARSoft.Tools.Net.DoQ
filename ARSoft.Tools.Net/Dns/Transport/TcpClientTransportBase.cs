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
			NoDelay = true,
			ReceiveTimeout = queryTimeout,
			SendTimeout = queryTimeout
		};

		try
		{
			if (!await client.TryConnectAsync(endpointInfo.DestinationAddress, _port, queryTimeout, token))
			{
				client.TryDispose();
				return null;
			}

			var stream = await GetStreamAsync(client, token);
			if (stream == null)
			{
				client.TryDispose();
				return null;
			}

			return new TcpClientConnection(this, (IPEndPoint) client.Client.RemoteEndPoint!, (IPEndPoint) client.Client.LocalEndPoint!, client, stream);
		}
		catch
		{
			client.TryDispose();
			return null;
		}
	}

	private class TcpClientConnection : IPipelineableClientConnection, IValueTaskPipelineableClientConnection
	{
		private const int ReadBufferSize = 8192;

		private readonly TcpClientTransportBase<TTransport> _transport;

		private readonly IPEndPoint _destinationEndPoint;
		private readonly IPEndPoint _localEndPoint;
		private readonly TcpClient _client;
		private readonly Stream _stream;
		private readonly byte[] _readBuffer = new byte[ReadBufferSize];
		private int _readOffset;
		private int _readAvailable;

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

		public ValueTask<DnsReceivedRawPackage?> ReceiveSingleValueTaskAsync(CancellationToken token = default)
		{
			if (_readAvailable >= DnsRawPackage.LENGTH_HEADER_LENGTH)
			{
				int fastLength = BinaryPrimitives.ReadUInt16BigEndian(_readBuffer.AsSpan(_readOffset, DnsRawPackage.LENGTH_HEADER_LENGTH));
				if (_readAvailable >= DnsRawPackage.LENGTH_HEADER_LENGTH + fastLength)
				{
					_readOffset += DnsRawPackage.LENGTH_HEADER_LENGTH;
					_readAvailable -= DnsRawPackage.LENGTH_HEADER_LENGTH;

					var fastBuffer = ArrayPool<byte>.Shared.Rent(fastLength + DnsRawPackage.LENGTH_HEADER_LENGTH);
					BinaryPrimitives.WriteUInt16BigEndian(fastBuffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) fastLength);
					if (fastLength > 0)
					{
						_readBuffer.AsSpan(_readOffset, fastLength).CopyTo(fastBuffer.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH, fastLength));
						_readOffset += fastLength;
						_readAvailable -= fastLength;
					}

					return new ValueTask<DnsReceivedRawPackage?>(
						new DnsReceivedRawPackage(fastBuffer, fastLength, _destinationEndPoint, _localEndPoint, isPooled: true));
				}
			}

			return ReceiveSingleSlowValueTaskAsync(token);
		}

		private async ValueTask<DnsReceivedRawPackage?> ReceiveSingleSlowValueTaskAsync(CancellationToken token)
		{
			byte[]? buffer = null;

			try
			{
				if (!await EnsureBufferedBytesAsync(DnsRawPackage.LENGTH_HEADER_LENGTH, token))
				{
					MarkFaulty();
					return null;
				}

				int length = BinaryPrimitives.ReadUInt16BigEndian(_readBuffer.AsSpan(_readOffset, DnsRawPackage.LENGTH_HEADER_LENGTH));
				_readOffset += DnsRawPackage.LENGTH_HEADER_LENGTH;
				_readAvailable -= DnsRawPackage.LENGTH_HEADER_LENGTH;

				buffer = ArrayPool<byte>.Shared.Rent(length + DnsRawPackage.LENGTH_HEADER_LENGTH);
				BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) length);

				int copied = Math.Min(_readAvailable, length);
				if (copied > 0)
				{
					_readBuffer.AsSpan(_readOffset, copied).CopyTo(buffer.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH, copied));
					_readOffset += copied;
					_readAvailable -= copied;
				}

				if (copied < length)
				{
					if (!await TryReadExactAsync(buffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH + copied, length - copied), token))
					{
						ArrayPool<byte>.Shared.Return(buffer);
						MarkFaulty();
						return null;
					}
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

		private async ValueTask<bool> EnsureBufferedBytesAsync(int neededBytes, CancellationToken token)
		{
			if (_readAvailable >= neededBytes)
				return true;

			if (_readOffset > 0)
			{
				if (_readAvailable > 0)
					Buffer.BlockCopy(_readBuffer, _readOffset, _readBuffer, 0, _readAvailable);
				_readOffset = 0;
			}

			while (_readAvailable < neededBytes)
			{
				if (token.IsCancellationRequested)
					return false;

				var chunk = await _stream.ReadAsync(_readBuffer.AsMemory(_readAvailable), token);
				if (chunk == 0)
					return false;

				_readAvailable += chunk;
			}

			return true;
		}

		private async ValueTask<bool> TryReadExactAsync(Memory<byte> buffer, CancellationToken token)
		{
			var readBytes = 0;

			while (readBytes < buffer.Length)
			{
				if (token.IsCancellationRequested)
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

		public bool IsAlive => !IsFaulty && _client.Connected;

		public bool IsFaulty { get; private set; }

		public void MarkFaulty()
		{
			IsFaulty = true;
		}

		public void Dispose()
		{
			MarkFaulty();
			if (_stream is System.Net.Security.SslStream sslStream && sslStream.IsAuthenticated && _client.Connected)
			{
				try
				{
					sslStream.ShutdownAsync().Wait(250);
				}
				catch
				{
					// ignored
				}
			}
			_stream.TryDispose();
			_client.TryDispose();
		}
	}
}