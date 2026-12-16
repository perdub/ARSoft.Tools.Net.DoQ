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

namespace ARSoft.Tools.Net.Dns;

internal class ResolveLoopProtector
{
	private readonly HashSet<DnsQuestion> _chain;

	public ResolveLoopProtector()
	{
		_chain = new HashSet<DnsQuestion>();
	}

	public ResolveLoopProtector(ResolveLoopProtector source)
	{
		_chain = new HashSet<DnsQuestion>(source._chain);
	}

	public Scope AddOrThrow(DomainName name, RecordType recordType, RecordClass recordClass)
	{
		var question = new DnsQuestion(name, recordType, recordClass);

		if (!_chain.Add(question))
			throw new Exception("DNS Resolve loop detected");

		return new Scope(_chain, question);
	}

	public readonly struct Scope : IDisposable
	{
		private readonly HashSet<DnsQuestion> _chain;
		private readonly DnsQuestion _question;

		public Scope(HashSet<DnsQuestion> chain, DnsQuestion question)
		{
			_chain = chain;
			_question = question;
		}

		public void Dispose()
		{
			_chain.Remove(_question);
		}
	}
}