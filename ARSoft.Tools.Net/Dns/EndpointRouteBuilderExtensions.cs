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
using System.Buffers.Text;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;

namespace ARSoft.Tools.Net.Dns;

public static class EndpointRouteBuilderExtensions
{
	public delegate Task<DnsMessageBase?> DnsHttpsRequestDelegate(DnsMessageBase query, HttpContext context, CancellationToken token);

	public delegate Task DnsQueryReceivedDelegate(QueryReceivedEventArgs eventArgs, HttpContext context, CancellationToken token);

	internal delegate Task<DnsRawPackage?> DnsRawPackageDelegate(DnsReceivedRawPackage query, HttpContext context, CancellationToken token);

	public static IEndpointConventionBuilder MapDnsOverHttps(
		this IEndpointRouteBuilder endpoints,
		DnsHttpsRequestDelegate handler)
	{
		return endpoints.MapDnsOverHttps("dns-query", handler);
	}

	public static IEndpointConventionBuilder MapDnsOverHttps(
		this IEndpointRouteBuilder endpoints,
		string pattern,
		DnsHttpsRequestDelegate handler)
	{
		return endpoints.MapDnsOverHttps(pattern, (package, context, token) => HandleRequestAsync(package, context, handler, token));
	}

	public static IEndpointConventionBuilder MapDnsOverHttps(
		this IEndpointRouteBuilder endpoints,
		string pattern,
		DnsQueryReceivedDelegate handler)
	{
		return endpoints.MapDnsOverHttps(pattern, handler, enableQueryPooling: false);
	}

	public static IEndpointConventionBuilder MapDnsOverHttps(
		this IEndpointRouteBuilder endpoints,
		string pattern,
		DnsQueryReceivedDelegate handler,
		bool enableQueryPooling)
	{
		return endpoints.MapDnsOverHttps(pattern, (package, context, token) => HandleQueryReceivedAsync(package, context, handler, enableQueryPooling, token));
	}

	private static async Task<DnsRawPackage?> HandleRequestAsync(DnsReceivedRawPackage content, HttpContext ctx, DnsHttpsRequestDelegate handler, CancellationToken token)
	{
		DnsMessageBase dnsQuery;

		try
		{
			dnsQuery = DnsMessageBase.CreateByFlag(content.ToArraySegment(false), null, null);
		}
		catch
		{
			await Results.StatusCode((int) HttpStatusCode.UnprocessableEntity).ExecuteAsync(ctx);
			return null;
		}

		DnsMessageBase? dnsResponse = null;
		try
		{
			dnsResponse = await handler(dnsQuery, ctx, token);
		}
		catch
		{
			// ignored
		}

		return (dnsResponse ?? dnsQuery.CreateFailureResponse()).Encode();
	}

	[ThreadStatic]
	private static DnsMessage? t_dohPooledQuery;

	[ThreadStatic]
	private static QueryReceivedEventArgs? t_dohCachedEventArgs;

	private static async Task<DnsRawPackage?> HandleQueryReceivedAsync(DnsReceivedRawPackage content, HttpContext ctx, DnsQueryReceivedDelegate handler, bool enableQueryPooling, CancellationToken token)
	{
		DnsMessageBase dnsQuery;
		DnsMessage? pooledQuery = null;

		try
		{
			var seg = content.ToArraySegment(false);
			var span = seg.AsSpan();
			if (enableQueryPooling
				&& span.Length >= 12
				&& (OperationCode) ((BinaryPrimitives.ReadUInt16BigEndian(span.Slice(2, 2)) & 0x7800) >> 11) != OperationCode.Update)
			{
				pooledQuery = t_dohPooledQuery;
				t_dohPooledQuery = null;
				pooledQuery ??= new DnsMessage(initializeTransactionId: false);
				pooledQuery.ReparseSpan(span, seg, null, null);
				dnsQuery = pooledQuery;
			}
			else
			{
				dnsQuery = DnsMessageBase.CreateByFlag(seg, null, null);
			}

			dnsQuery.RawPacketBytes = content.PayloadMemory;
		}
		catch
		{
			if (pooledQuery != null)
			{
				pooledQuery.ResetForPool();
				t_dohPooledQuery = pooledQuery;
			}

			await Results.StatusCode((int) HttpStatusCode.UnprocessableEntity).ExecuteAsync(ctx);
			return null;
		}

		QueryReceivedEventArgs? eventArgs = null;
		if (enableQueryPooling)
		{
			eventArgs = t_dohCachedEventArgs;
			if (eventArgs != null)
			{
				t_dohCachedEventArgs = null;
				eventArgs.Reset(dnsQuery, TransportProtocol.Https, content.RemoteEndpoint);
			}
			else
			{
				eventArgs = new QueryReceivedEventArgs(dnsQuery, TransportProtocol.Https, content.RemoteEndpoint);
			}
		}
		else
		{
			eventArgs = new QueryReceivedEventArgs(dnsQuery, TransportProtocol.Https, content.RemoteEndpoint);
		}

		var syncCompleted = false;
		try
		{
			var handlerTask = handler(eventArgs, ctx, token);
			if (handlerTask.IsCompletedSuccessfully)
			{
				syncCompleted = true;
			}
			else
			{
				await handlerTask.ConfigureAwait(false);
			}
		}
		catch
		{
			syncCompleted = false;
		}
		finally
		{
			dnsQuery.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
		}

		DnsRawPackage responsePackage;
		var rawPackageOwnedByEventArgs = false;
		if (enableQueryPooling && eventArgs.TryDetachPreEncodedBuffer(out var preEncodedBuffer, out var preEncodedLength))
		{
			responsePackage = new DnsRawPackage(
				new ArraySegment<byte>(preEncodedBuffer, 0, DnsRawPackage.LENGTH_HEADER_LENGTH + preEncodedLength),
				preEncodedLength,
				preEncodedBuffer);
		}
		else if (eventArgs.RawResponsePackage != null)
		{
			responsePackage = eventArgs.RawResponsePackage;
			rawPackageOwnedByEventArgs = true;
		}
		else
		{
			responsePackage = (eventArgs.Response ?? dnsQuery.CreateFailureResponse()).Encode();
		}

		if (syncCompleted)
		{
			if (pooledQuery != null && !ReferenceEquals(eventArgs.Response, dnsQuery) && dnsQuery.TSigOptions == null)
			{
				pooledQuery.ResetForPool();
				t_dohPooledQuery = pooledQuery;
			}

			if (enableQueryPooling && !rawPackageOwnedByEventArgs)
			{
				eventArgs.Reset(null!, default, null!);
				t_dohCachedEventArgs = eventArgs;
			}
		}

		return responsePackage;
	}

	internal static IEndpointConventionBuilder MapDnsOverHttps(
		this IEndpointRouteBuilder endpoints,
		string pattern,
		DnsRawPackageDelegate handler)
	{
		return endpoints.Map(pattern, (HttpContext ctx, CancellationToken token) => HandleRequestAsync(ctx, token, handler));
	}

	private const string _DOH_CONTENT_TYPE = "application/dns-message";
	private static readonly IPEndPoint _emptyEndPoint = new(IPAddress.None, 0);

	private static async Task HandleRequestAsync(HttpContext ctx, CancellationToken token, DnsRawPackageDelegate handler)
	{
		string? contentType;
		byte[]? rentedBuffer = null;
		int payloadLength;

		try
		{
			if (HttpMethods.IsGet(ctx.Request.Method))
			{
				if (!ctx.Request.Query.TryGetValue("dns", out var queryValues) || queryValues.Count != 1)
				{
					await Results.BadRequest().ExecuteAsync(ctx);
					return;
				}

				var queryText = queryValues[0];
				if (string.IsNullOrEmpty(queryText) || queryText.Length > 700)
				{
					await Results.BadRequest().ExecuteAsync(ctx);
					return;
				}

				var maxDecodedLen = Base64Url.GetMaxDecodedLength(queryText.Length);
				rentedBuffer = ArrayPool<byte>.Shared.Rent(DnsRawPackage.LENGTH_HEADER_LENGTH + maxDecodedLen);
				try
				{
					if (!Base64Url.TryDecodeFromChars(queryText, rentedBuffer.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH), out payloadLength))
					{
						await Results.BadRequest().ExecuteAsync(ctx);
						return;
					}
				}
				catch (FormatException)
				{
					await Results.BadRequest().ExecuteAsync(ctx);
					return;
				}

				contentType = _DOH_CONTENT_TYPE;
			}
			else if (HttpMethods.IsPost(ctx.Request.Method))
			{
				const int maxPostPayload = 510;
				rentedBuffer = ArrayPool<byte>.Shared.Rent(DnsRawPackage.LENGTH_HEADER_LENGTH + maxPostPayload + 1);
				var read = 0;
				while (read <= maxPostPayload)
				{
					var chunk = await ctx.Request.Body.ReadAsync(rentedBuffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH + read, maxPostPayload + 1 - read), token);
					if (chunk == 0)
						break;
					read += chunk;
				}

				payloadLength = read;
				contentType = ctx.Request.ContentType;
			}
			else
			{
				await Results.StatusCode((int) HttpStatusCode.MethodNotAllowed).ExecuteAsync(ctx);
				return;
			}

			if (!string.Equals(contentType, _DOH_CONTENT_TYPE, StringComparison.OrdinalIgnoreCase))
			{
				await Results.StatusCode((int) HttpStatusCode.UnsupportedMediaType).ExecuteAsync(ctx);
				return;
			}

			if (DnsRawPackage.LENGTH_HEADER_LENGTH + payloadLength > 512)
			{
				await Results.StatusCode((int) HttpStatusCode.MethodNotAllowed).ExecuteAsync(ctx);
				return;
			}

			var remoteEndpoint = _emptyEndPoint;
			var httpConnectionFeature = ctx.Features.Get<IHttpConnectionFeature>();
			if (httpConnectionFeature != null)
			{
				remoteEndpoint = new IPEndPoint(httpConnectionFeature.RemoteIpAddress ?? IPAddress.None, httpConnectionFeature.RemotePort);
			}

			BinaryPrimitives.WriteUInt16BigEndian(rentedBuffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) payloadLength);
			var receivedPackage = new DnsReceivedRawPackage(rentedBuffer, payloadLength, remoteEndpoint, _emptyEndPoint, isPooled: true);
			rentedBuffer = null;

			DnsRawPackage? response = null;
			try
			{
				response = await handler(receivedPackage, ctx, token);

				if (response == null)
				{
					await Results.StatusCode((int) HttpStatusCode.InternalServerError).ExecuteAsync(ctx);
				}
				else
				{
					ctx.Response.ContentType = _DOH_CONTENT_TYPE;
					ctx.Response.ContentLength = response.Length;
					ctx.Response.StatusCode = (int) HttpStatusCode.OK;
					await ctx.Response.Body.WriteAsync(response.PayloadMemory, token);
				}
			}
			finally
			{
				receivedPackage.ReturnPooledBuffer();
				response?.ReturnPooledBuffer();
			}
		}
		finally
		{
			if (rentedBuffer != null)
				ArrayPool<byte>.Shared.Return(rentedBuffer);
		}
	}
}