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
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;

namespace ARSoft.Tools.Net.Dns;

public static class EndpointRouteBuilderExtensions
{
	public delegate Task<DnsMessageBase?> DnsHttpsRequestDelegate(DnsMessageBase query, HttpContext context, CancellationToken token);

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
		byte[]? getContent = null;
		byte[]? postPooled = null;
		int payloadLength;

		try
		{
			if (ctx.Request.Method == HttpMethod.Get.Method)
			{
				if (!ctx.Request.Query.TryGetValue("dns", out var queryValues) || queryValues.Count != 1)
				{
					await Results.BadRequest().ExecuteAsync(ctx);
					return;
				}

				try
				{
					var queryText = queryValues[0];
					if (string.IsNullOrEmpty(queryText))
					{
						await Results.BadRequest().ExecuteAsync(ctx);
						return;
					}

					var requiredPadding = (4 - queryText.Length % 4) % 4;

					getContent = (queryText + new string('=', requiredPadding)).FromBase64UrlString(2);
					payloadLength = getContent.Length - DnsRawPackage.LENGTH_HEADER_LENGTH;
				}
				catch
				{
					await Results.BadRequest().ExecuteAsync(ctx);
					return;
				}

				contentType = _DOH_CONTENT_TYPE;
			}
			else if (ctx.Request.Method == HttpMethod.Post.Method)
			{
				const int maxPostPayload = 510;
				postPooled = ArrayPool<byte>.Shared.Rent(DnsRawPackage.LENGTH_HEADER_LENGTH + maxPostPayload + 1);
				var read = 0;
				while (read <= maxPostPayload)
				{
					var chunk = await ctx.Request.Body.ReadAsync(postPooled.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH + read, maxPostPayload + 1 - read), token);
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

			if (contentType != _DOH_CONTENT_TYPE)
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
			var localEndpoint = _emptyEndPoint;

			var httpConnectionFeature = ctx.Features.Get<IHttpConnectionFeature>();
			if (httpConnectionFeature != null)
			{
				remoteEndpoint = new IPEndPoint(httpConnectionFeature.RemoteIpAddress ?? IPAddress.None, httpConnectionFeature.RemotePort);
				localEndpoint = new IPEndPoint(httpConnectionFeature.LocalIpAddress ?? IPAddress.None, httpConnectionFeature.LocalPort);
			}

			DnsReceivedRawPackage receivedPackage;
			if (postPooled != null)
			{
				BinaryPrimitives.WriteUInt16BigEndian(postPooled.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) payloadLength);
				receivedPackage = new DnsReceivedRawPackage(postPooled, payloadLength, remoteEndpoint, localEndpoint, isPooled: true);
				postPooled = null;
			}
			else
			{
				BinaryPrimitives.WriteUInt16BigEndian(getContent.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) payloadLength);
				receivedPackage = new DnsReceivedRawPackage(getContent!, remoteEndpoint, localEndpoint);
			}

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
			if (postPooled != null)
				ArrayPool<byte>.Shared.Return(postPooled);
		}
	}
}