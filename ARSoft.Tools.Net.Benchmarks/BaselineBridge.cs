using System.Reflection;
using System.Runtime.Loader;

namespace ARSoft.Tools.Net.Benchmarks;

internal sealed class BaselineLoadContext : AssemblyLoadContext
{
	private readonly AssemblyDependencyResolver _resolver;

	public BaselineLoadContext(string mainAssemblyPath)
		: base("BaselineARSoft361", isCollectible: false)
	{
		_resolver = new AssemblyDependencyResolver(mainAssemblyPath);
	}

	protected override Assembly? Load(AssemblyName assemblyName)
	{
		string? path = _resolver.ResolveAssemblyToPath(assemblyName);
		return path != null ? LoadFromAssemblyPath(path) : null;
	}
}

internal static class BaselineBridge
{
	private static readonly object _initLock = new();
	private static bool _initialized;
	private static Type? _workloadsType;

	public static Func<byte[], int> ParseSmallQuery = null!;
	public static Func<byte[], int> ParseComplexResponse = null!;
	public static Func<byte[], int> ServerCreateByFlagAndEncodeResponse = null!;
	public static Func<int> EncodeComplexResponse = null!;
	public static Func<byte[], int> RawPackageConstruct = null!;
	public static Func<string, int> DomainNameParseHashCompare = null!;
	public static Func<int> DnsCacheTryGetHit = null!;
	public static Action SetupLoopbackTransports = null!;
	public static Action CleanupLoopbackTransports = null!;
	public static Func<int> UdpLoopbackSingleQuery = null!;
	public static Func<int> TcpLoopbackPooledQuery = null!;
	public static Func<Task<int>> UdpLoopbackBurst64 = null!;
	public static Func<Task<int>> TcpLoopbackBurst64 = null!;

	public static void EnsureInitialized()
	{
		if (_initialized)
			return;

		lock (_initLock)
		{
			if (_initialized)
				return;

			string baselineDllPath = ResolveBaselineAssemblyPath();
			var alc = new BaselineLoadContext(baselineDllPath);
			var asm = alc.LoadFromAssemblyPath(baselineDllPath);
			_workloadsType = asm.GetType("ARSoft.Tools.Net.Benchmarks.Baseline.BaselineWorkloads", throwOnError: true)!;

			_workloadsType.GetMethod("InitStaticData", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, null);

			ParseSmallQuery = Bind<Func<byte[], int>>("ParseSmallQuery");
			ParseComplexResponse = Bind<Func<byte[], int>>("ParseComplexResponse");
			ServerCreateByFlagAndEncodeResponse = Bind<Func<byte[], int>>("ServerCreateByFlagAndEncodeResponse");
			EncodeComplexResponse = Bind<Func<int>>("EncodeComplexResponse");
			RawPackageConstruct = Bind<Func<byte[], int>>("RawPackageConstruct");
			DomainNameParseHashCompare = Bind<Func<string, int>>("DomainNameParseHashCompare");
			DnsCacheTryGetHit = Bind<Func<int>>("DnsCacheTryGetHit");
			SetupLoopbackTransports = Bind<Action>("SetupLoopbackTransports");
			CleanupLoopbackTransports = Bind<Action>("CleanupLoopbackTransports");
			UdpLoopbackSingleQuery = Bind<Func<int>>("UdpLoopbackSingleQuery");
			TcpLoopbackPooledQuery = Bind<Func<int>>("TcpLoopbackPooledQuery");
			UdpLoopbackBurst64 = Bind<Func<Task<int>>>("UdpLoopbackBurst64");
			TcpLoopbackBurst64 = Bind<Func<Task<int>>>("TcpLoopbackBurst64");

			_initialized = true;
		}
	}

	private static TDelegate Bind<TDelegate>(string methodName)
		where TDelegate : Delegate
	{
		var method = _workloadsType!.GetMethod(methodName, BindingFlags.Public | BindingFlags.Static)!;
		return (TDelegate) Delegate.CreateDelegate(typeof(TDelegate), method);
	}

	private static string ResolveBaselineAssemblyPath()
	{
		string direct = Path.Combine(AppContext.BaseDirectory, "baseline", "ARSoft.Tools.Net.Benchmarks.Baseline.dll");
		if (File.Exists(direct))
			return direct;

		var dir = new DirectoryInfo(AppContext.BaseDirectory);
		while (dir != null)
		{
			string candidate = Path.Combine(dir.FullName, "baseline", "ARSoft.Tools.Net.Benchmarks.Baseline.dll");
			if (File.Exists(candidate))
				return candidate;

			string tfmName = $"net{Environment.Version.Major}.0";
			string projCandidate = Path.Combine(dir.FullName, "ARSoft.Tools.Net.Benchmarks.Baseline", "bin", "Release", tfmName, "ARSoft.Tools.Net.Benchmarks.Baseline.dll");
			if (File.Exists(projCandidate))
				return projCandidate;

			dir = dir.Parent;
		}

		throw new FileNotFoundException($"Could not locate ARSoft.Tools.Net.Benchmarks.Baseline.dll from '{AppContext.BaseDirectory}'.");
	}
}
