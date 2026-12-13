namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   Application error codes for DNS over Dedicated QUIC Connections (DoQ) as defined in
///   <a href="https://www.rfc-editor.org/rfc/rfc9250.html#section-4.3">RFC 9250 Section 4.3</a>.
/// </summary>
public enum DoQErrorCode : long
{
	/// <summary>
	///   No error. Used when the connection or stream needs to be closed, but there is no error to signal.
	/// </summary>
	NoError = 0x0,

	/// <summary>
	///   The DoQ implementation encountered an internal error and is incapable of pursuing the transaction or the connection.
	/// </summary>
	InternalError = 0x1,

	/// <summary>
	///   The DoQ implementation encountered a protocol error and is forcibly aborting the connection.
	/// </summary>
	ProtocolError = 0x2,

	/// <summary>
	///   A DoQ client uses this to signal that it wants to cancel an outstanding transaction.
	/// </summary>
	RequestCancelled = 0x3,

	/// <summary>
	///   A DoQ implementation uses this to signal when closing a connection due to excessive load.
	/// </summary>
	ExcessiveLoad = 0x4,

	/// <summary>
	///   A DoQ implementation uses this in the absence of a more specific error code.
	/// </summary>
	UnspecifiedError = 0x5,

	/// <summary>
	///   An alternative error code used for tests.
	/// </summary>
	ErrorReserved = 0xd098ea5e,
}

internal static class DoQErrorCodeExtensions
{
	/// <summary>
	///   Normalizes an application error code per RFC 9250 Section 4.3.4:
	///   unknown or reserved error codes MUST be treated as equivalent to <see cref="DoQErrorCode.UnspecifiedError" />.
	/// </summary>
	public static DoQErrorCode Normalize(long errorCode)
	{
		return errorCode switch
		{
			(long) DoQErrorCode.NoError => DoQErrorCode.NoError,
			(long) DoQErrorCode.InternalError => DoQErrorCode.InternalError,
			(long) DoQErrorCode.ProtocolError => DoQErrorCode.ProtocolError,
			(long) DoQErrorCode.RequestCancelled => DoQErrorCode.RequestCancelled,
			(long) DoQErrorCode.ExcessiveLoad => DoQErrorCode.ExcessiveLoad,
			(long) DoQErrorCode.UnspecifiedError => DoQErrorCode.UnspecifiedError,
			_ => DoQErrorCode.UnspecifiedError
		};
	}
}
