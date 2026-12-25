using System.Net;

namespace ARSoft.Tools.Net.Dns;

internal interface IValueTaskClientTransport
{
	ValueTask<IClientConnection?> ConnectValueTaskAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = default);
	ValueTask<IClientConnection?> GetPooledConnectionValueTaskAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token = default);
}

internal interface IValueTaskClientConnection
{
	ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default);
	ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(DnsMessageIdentification identification, CancellationToken token = default);
}

internal interface IValueTaskPipelineableClientConnection : IValueTaskClientConnection
{
	ValueTask<DnsReceivedRawPackage?> ReceiveSingleValueTaskAsync(CancellationToken token = default);
}

internal interface IValueTaskServerTransport
{
	int PreferredConcurrency { get; }
	ValueTask<IServerConnection?> AcceptConnectionValueTaskAsync(CancellationToken token = default);
}

internal interface IServerTransportExceptionSource
{
	event Action<Exception>? ExceptionThrown;
}

internal interface IKeepAliveServerTransport
{
	int KeepAlive { get; }
	bool SendEdnsKeepAliveOption { get; }
}

internal interface IBatchUdpServerTransport : IValueTaskServerTransport
{
	IBatchServerSession? CreateBatchSession();
}

internal interface IBatchServerSession : IDisposable
{
	int DrainReady(Span<IServerConnection?> destination);
	bool TryEnqueueSend(IPEndPoint remoteEndpoint, DnsRawPackage package);
	bool TryEnqueueSendBuffer(IPEndPoint remoteEndpoint, byte[] pooledBuffer, int payloadLength);
	ValueTask FlushAsync(CancellationToken token = default);
}

internal interface IValueTaskServerConnection
{
	ValueTask<bool> InitializeValueTaskAsync(CancellationToken token = default);
	ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(CancellationToken token = default);
	ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default);
}
