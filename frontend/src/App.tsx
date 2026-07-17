import PackageLockUploader from "./components/PackageLockUploader";

export default function App() {
  return (
    <main className="min-h-screen bg-slate-950 px-6 py-12 text-slate-100">
      <div className="mx-auto max-w-3xl space-y-8">
        <header className="text-center">
          <h1 className="text-3xl font-semibold tracking-tight">
            supply-chain-scan
          </h1>

          <p className="mt-4 text-slate-400">
            Upload a{" "}
            <code className="text-slate-200">package-lock.json</code> and the
            backend will report any known vulnerabilities from{" "}
            <a
              className="underline hover:text-white"
              href="https://osv.dev"
              target="_blank"
              rel="noreferrer"
            >
              osv.dev
            </a>
            .
          </p>
        </header>

        <PackageLockUploader />
      </div>
    </main>
  );
}