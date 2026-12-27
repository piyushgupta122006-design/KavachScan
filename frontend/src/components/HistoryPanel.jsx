import { MODULE_BADGE_STYLES, VERDICT_STYLES } from "../utils/styles";

export default function HistoryPanel({
  history,
  activeHistoryId,
  statelessMode = null,
  onSelectHistory,
  onRefresh,
  onClearHistory,
}) {
  return (
    <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-base font-semibold text-white">
            {statelessMode === false
              ? "3. Recent Local SQLite History"
              : "3. Recent Scan History"}
          </h2>
          {statelessMode === true && (
            <span className="text-[11px] font-medium px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300">
              Browser-Only History
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {statelessMode === true && (
            <button
              type="button"
              onClick={onClearHistory}
              disabled={history.length === 0}
              className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-300 cursor-pointer disabled:cursor-not-allowed"
            >
              Clear
            </button>
          )}
          <button
            type="button"
            onClick={onRefresh}
            className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
          >
            Refresh
          </button>
        </div>
      </div>

      {history.length === 0 ? (
        <p className="text-sm text-slate-400">No scans stored yet.</p>
      ) : (
        <div className="divide-y divide-slate-800 border border-slate-800 rounded bg-slate-950">
          {history.map((item) => {
            const isActive = activeHistoryId === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectHistory(item)}
                className={`w-full text-left px-3 py-2.5 flex items-center justify-between gap-4 cursor-pointer transition-colors ${
                  isActive
                    ? "bg-slate-900 border-l-2 border-l-indigo-500"
                    : "hover:bg-slate-900/70"
                }`}
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`text-[11px] font-mono px-1.5 py-0.5 rounded border shrink-0 ${
                        MODULE_BADGE_STYLES[item.category] ||
                        "bg-slate-800 text-slate-300 border-slate-700"
                      }`}
                    >
                      {item.category}
                    </span>
                    <span className="text-sm font-mono text-slate-200 truncate">
                      {item.target}
                    </span>
                  </div>
                  <div className="text-xs text-slate-500">
                    {new Date(item.created_at).toLocaleString()}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-xs font-mono text-slate-300">
                    {item.risk_score}/100
                  </span>
                  <span
                    className={`text-xs px-2 py-0.5 rounded border font-semibold ${
                      VERDICT_STYLES[item.verdict] ||
                      "bg-slate-800 text-slate-200 border-slate-700"
                    }`}
                  >
                    {item.verdict}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}
