using BenchmarkDotNet.Running;

namespace ARSoft.Tools.Net.Benchmarks;

public static class Program
{
	public static void Main(string[] args)
	{
		BenchmarkSwitcher
			.FromAssembly(typeof(Program).Assembly)
			.Run(args);
	}
}
