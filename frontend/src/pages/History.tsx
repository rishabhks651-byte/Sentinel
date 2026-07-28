import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, Search, Globe, Shield, Hash, ChevronLeft, ChevronRight, Loader2 } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { threatService } from '../services/threat';
import type { ThreatAnalysis } from '../types/threat';

const TYPE_ICONS: Record<string, any> = {
  url: Globe,
  domain: Globe,
  ip: Shield,
  hash: Hash,
};

function AnalysisRow({ analysis }: { analysis: ThreatAnalysis }) {
  const navigate = useNavigate();
  const TypeIcon = TYPE_ICONS[analysis.input_type] || Search;
  const riskLevel = analysis.risk_level || 'unknown';
  const badgeVariant = riskLevel === 'high' ? 'danger' : riskLevel === 'medium' ? 'warning' : riskLevel === 'low' ? 'info' : 'success';

  return (
    <div
      onClick={() => navigate(`/analyze/${analysis.id}`)}
      className="flex items-center gap-4 p-4 rounded-lg bg-surface-900/50 border border-surface-800 hover:border-surface-600 cursor-pointer transition-colors"
    >
      <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${
        analysis.input_type === 'ip' ? 'bg-info-600/20' :
        analysis.input_type === 'hash' ? 'bg-surface-800' :
        'bg-brand-600/20'
      }`}>
        <TypeIcon className={`w-5 h-5 ${
          analysis.input_type === 'ip' ? 'text-info-400' :
          analysis.input_type === 'hash' ? 'text-surface-400' :
          'text-brand-400'
        }`} />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 mb-0.5">
          <span className="text-sm font-medium text-surface-200 capitalize">{analysis.input_type}</span>
          <span className="text-xs text-surface-500 px-1.5 py-0.5 rounded bg-surface-800">{analysis.input_value.length > 40 ? analysis.input_value.slice(0, 40) + '...' : analysis.input_value}</span>
        </div>
        <p className="text-xs text-surface-500 truncate">
          {analysis.summary || analysis.error_message || 'No summary'}
        </p>
      </div>
      <div className="text-right flex items-center gap-2">
        {analysis.duration_ms != null && (
          <span className="text-xs text-surface-500">{analysis.duration_ms}ms</span>
        )}
        <Badge variant={badgeVariant}>
          {riskLevel.toUpperCase()} {analysis.risk_score != null ? `(${analysis.risk_score})` : ''}
        </Badge>
        <span className="text-xs text-surface-500">
          {new Date(analysis.created_at).toLocaleDateString()}
        </span>
      </div>
    </div>
  );
}

export function HistoryPage() {
  const [analyses, setAnalyses] = useState<ThreatAnalysis[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const pageSize = 20;

  useEffect(() => {
    loadHistory();
  }, [page]);

  async function loadHistory() {
    setLoading(true);
    try {
      const data = await threatService.getHistory(page, pageSize);
      setAnalyses(data.items);
      setTotal(data.total);
    } catch {
      // silently fail
    } finally {
      setLoading(false);
    }
  }

  const totalPages = Math.ceil(total / pageSize);

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white">Analysis History</h1>
        <p className="text-surface-400 mt-1">View past threat analysis results</p>
      </div>

      <Card padding="lg">
        <div className="flex items-center gap-4 mb-6">
          <div className="w-10 h-10 rounded-xl bg-surface-800 flex items-center justify-center">
            <Clock className="w-5 h-5 text-surface-400" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">Recent Analyses</h2>
            <p className="text-surface-400 text-sm">{total} total analyses</p>
          </div>
        </div>

        {loading ? (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="w-6 h-6 animate-spin text-brand-400" />
          </div>
        ) : analyses.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-surface-500">
            <Search className="w-12 h-12 mb-3 opacity-50" />
            <p className="text-sm">No analyses yet. Run your first analysis to see history here.</p>
          </div>
        ) : (
          <div className="space-y-2">
            {analyses.map((a) => (
              <AnalysisRow key={a.id} analysis={a} />
            ))}
          </div>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-between mt-6 pt-4 border-t border-surface-800">
            <span className="text-sm text-surface-500">
              Page {page} of {totalPages} ({total} total)
            </span>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1}
                className="p-2 rounded-lg text-surface-400 hover:text-surface-200 hover:bg-surface-800 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
                className="p-2 rounded-lg text-surface-400 hover:text-surface-200 hover:bg-surface-800 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
