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

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;

namespace ARSoft.Tools.Net.Dns
{
	// ReSharper disable once InconsistentNaming
	internal class TSigAlgorithmHelper
	{
		private static readonly DomainName _md5Name = DomainName.Parse("hmac-md5.sig-alg.reg.int");
		private static readonly DomainName _sha1Name = DomainName.Parse("hmac-sha1");
		private static readonly DomainName _sha224Name = DomainName.Parse("hmac-sha224");
		private static readonly DomainName _sha256Name = DomainName.Parse("hmac-sha256");
		private static readonly DomainName _sha256_128Name = DomainName.Parse("hmac-sha256-128");
		private static readonly DomainName _sha384Name = DomainName.Parse("hmac-sha384");
		private static readonly DomainName _sha384_192Name = DomainName.Parse("hmac-sha384-192");
		private static readonly DomainName _sha512Name = DomainName.Parse("hmac-sha512");
		private static readonly DomainName _sha512_256Name = DomainName.Parse("hmac-sha512-256");
		private static readonly DomainName _unknownName = DomainName.Parse("unknown");

		public static DomainName GetDomainName(TSigAlgorithm algorithm)
		{
			return algorithm switch
			{
				TSigAlgorithm.Md5 => _md5Name,
				TSigAlgorithm.Sha1 => _sha1Name,
				TSigAlgorithm.Sha224 => _sha224Name,
				TSigAlgorithm.Sha256 => _sha256Name,
				TSigAlgorithm.Sha256_128 => _sha256_128Name,
				TSigAlgorithm.Sha384 => _sha384Name,
				TSigAlgorithm.Sha384_192 => _sha384_192Name,
				TSigAlgorithm.Sha512 => _sha512Name,
				TSigAlgorithm.Sha512_256 => _sha512_256Name,
				_ => _unknownName,
			};
		}

		public static TSigAlgorithm GetAlgorithmByName(DomainName name)
		{
			if (name.Equals(_sha256Name))
				return TSigAlgorithm.Sha256;
			if (name.Equals(_md5Name))
				return TSigAlgorithm.Md5;
			if (name.Equals(_sha1Name))
				return TSigAlgorithm.Sha1;
			if (name.Equals(_sha512Name))
				return TSigAlgorithm.Sha512;
			if (name.Equals(_sha384Name))
				return TSigAlgorithm.Sha384;
			if (name.Equals(_sha224Name))
				return TSigAlgorithm.Sha224;
			if (name.Equals(_sha256_128Name))
				return TSigAlgorithm.Sha256_128;
			if (name.Equals(_sha384_192Name))
				return TSigAlgorithm.Sha384_192;
			if (name.Equals(_sha512_256Name))
				return TSigAlgorithm.Sha512_256;

			return TSigAlgorithm.Unknown;
		}

		public static HMac? GetHashAlgorithm(TSigAlgorithm algorithm)
		{
			return algorithm switch
			{
				TSigAlgorithm.Md5 => new HMac(new MD5Digest()),
				TSigAlgorithm.Sha1 => new HMac(new Sha1Digest()),
				TSigAlgorithm.Sha224 => new HMac(new Sha224Digest()),
				TSigAlgorithm.Sha256 or TSigAlgorithm.Sha256_128 => new HMac(new Sha256Digest()),
				TSigAlgorithm.Sha384 or TSigAlgorithm.Sha384_192 => new HMac(new Sha384Digest()),
				TSigAlgorithm.Sha512 or TSigAlgorithm.Sha512_256 => new HMac(new Sha512Digest()),
				_ => null,
			};
		}

		internal static int GetMaxHashSize(TSigAlgorithm algorithm)
		{
			return algorithm switch
			{
				TSigAlgorithm.Md5 => 16,
				TSigAlgorithm.Sha1 => 20,
				TSigAlgorithm.Sha224 => 28,
				TSigAlgorithm.Sha256 or TSigAlgorithm.Sha256_128 => 32,
				TSigAlgorithm.Sha384 or TSigAlgorithm.Sha384_192 => 48,
				TSigAlgorithm.Sha512 or TSigAlgorithm.Sha512_256 => 64,
				_ => 0,
			};
		}
	}
}