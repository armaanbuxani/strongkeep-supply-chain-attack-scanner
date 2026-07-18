import type {
  ScanSuccessResponse,
} from "@supply-chain-scan/shared";

interface DependencyListProps {
  result: ScanSuccessResponse;
}

export default function DependencyList({
  result,
}: DependencyListProps) {
  return (
    <section
      className="mt-6 space-y-4"
      aria-labelledby="dependency-results-title"
    >
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-500">
            Lockfile version
          </p>

          <p className="mt-2 text-2xl font-semibold text-white">
            v{result.lockfile.version}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-500">
            Unique package versions
          </p>

          <p className="mt-2 text-2xl font-semibold text-white">
            {result.lockfile.dependencyCount}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-500">
            Installed locations
          </p>

          <p className="mt-2 text-2xl font-semibold text-white">
            {result.lockfile.installationCount}
          </p>
        </div>
      </div>

      {result.warnings.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100">
          <p className="font-medium">
            Parsed with{" "}
            {result.warnings.length} warning
            {result.warnings.length === 1
              ? ""
              : "s"}
          </p>

          <ul className="mt-2 space-y-1 text-amber-200/80">
            {result.warnings.map(
              (warning, index) => (
                <li
                  key={`${warning.code}-${warning.path}-${index}`}
                >
                  {warning.message}{" "}
                  <code>{warning.path}</code>
                </li>
              ),
            )}
          </ul>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/60">
        <div className="border-b border-slate-800 px-4 py-3">
          <h2
            id="dependency-results-title"
            className="font-semibold text-slate-100"
          >
            Extracted dependencies
          </h2>

          <p className="mt-1 text-sm text-slate-500">
            Every unique package and exact
            installed version found in the
            lockfile&apos;s packages map.
          </p>
        </div>

        {result.dependencies.length === 0 ? (
          <div className="px-4 py-10 text-center">
            <p className="font-medium text-slate-200">
              No dependencies found
            </p>

            <p className="mt-1 text-sm text-slate-500">
              This is a valid lockfile, but
              its packages map contains no
              installed dependencies.
            </p>
          </div>
        ) : (
          <div className="max-h-[32rem] overflow-auto">
            <table className="w-full min-w-[620px] text-left text-sm">
              <thead className="sticky top-0 bg-slate-900 text-xs uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-3 font-medium">
                    Package
                  </th>

                  <th className="px-4 py-3 font-medium">
                    Version
                  </th>

                  <th className="px-4 py-3 font-medium">
                    Install path
                  </th>
                </tr>
              </thead>

              <tbody className="divide-y divide-slate-800">
                {result.dependencies.map(
                  (dependency) => (
                    <tr
                      key={`${dependency.name}@${dependency.version}`}
                      className="align-top"
                    >
                      <td className="px-4 py-3 font-medium text-slate-200">
                        {dependency.name}
                      </td>

                      <td className="px-4 py-3 font-mono text-slate-300">
                        {dependency.version}
                      </td>

                      <td className="px-4 py-3 text-xs text-slate-500">
                        <ul className="space-y-1">
                          {dependency.paths.map(
                            (path) => (
                              <li key={path}>
                                <code>
                                  {path}
                                </code>
                              </li>
                            ),
                          )}
                        </ul>
                      </td>
                    </tr>
                  ),
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}