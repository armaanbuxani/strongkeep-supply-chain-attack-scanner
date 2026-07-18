import PackageLockUploader from "./components/PackageLockUploader";

export default function App() {
  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-xl text-center space-y-4">
        <h1 className="text-3xl font-semibold tracking-tight">
          supply-chain-scan
        </h1>

        <p className="text-slate-400">
          Upload a <code className="text-slate-200">package-lock.json</code> and
          the backend will report any known vulnerabilities from{" "}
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

        <PackageLockUploader />
      </div>
    </main>
  );
}