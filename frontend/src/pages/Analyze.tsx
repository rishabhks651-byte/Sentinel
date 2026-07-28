import { useState } from 'react';
import { Search, Shield, Globe, Hash, Network, AlertTriangle, CheckCircle2, HelpCircle, Loader2, FileText, Cpu, Lightbulb } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Alert } from '../components/ui/Alert';
import { threatService } from '../services/threat';
import { aiService } from '../services/ai';
import { getErrorMessage } from '../lib/api';
import type { ThreatAnalysis } from '../types/threat';
import type { AIAnalysis } from '../types/ai';

const SEVERITY_COLORS: Record<string, 'danger' | 'warning' | 'info' | 'success'> = {
  high: 'danger',
  medium: 'warning',
  low: 'info',
};

const INPUT_OPTIONS = [
  { type: 'url', label: 'URL', icon: Globe, description: 'Analyze a website URL' },
  { type: 'domain', label: 'Domain', icon: Network, description: 'Check a domain name' },
  { type: 'ip', label: 'IP Address', icon: Shield, description: 'Look up an IP address' },
  { type: 'hash', label: 'File Hash', icon: Hash, description: 'Check MD5, SHA1, or SHA256' },
] as const;

function RiskLevelBadge({ level, score }: { level: string | null | undefined; score: number | null | undefined }) {
  const variant = level === 'high' ? 'danger' : level === 'medium' ? 'warning' : level === 'low' ? 'info' : 'success';
  const label = level ? `${level.toUpperCase()} (${score ?? '?'})` : 'N/A';
  return <Badge variant={variant as any}>{label}</Badge>;
}

function ConfidenceBadge({ confidence }: { confidence: string | null | undefined }) {
  if (!confidence) return null;
  const variant = confidence === 'high' ? 'success' : confidence === 'medium' ? 'warning' : 'info';
  return <Badge variant={variant as any}>{confidence} confidence</Badge>;
}

function ProviderResultCard({ name, result }: { name: string; result: any }) {
  const IconComponent = result?.status === 'success' ? CheckCircle2 : result?.status === 'unavailable' ? HelpCircle : AlertTriangle;
  const color = result?.status === 'success' ? 'text-success-400' : result?.status === 'unavailable' ? 'text-surface-500' : 'text-warning-400';

  return (
    <div className="flex items-start gap-3 p-3 rounded-lg bg-surface-900/50 border border-surface-800">
      <div className={`w-8 h-8 rounded-lg bg-surface-800 flex items-center justify-center ${color}`}>
        <IconComponent className="w-4 h-4" />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <span className="text-sm font-medium text-surface-200 capitalize">{name}</span>
          <Badge variant={result?.status === 'success' ? 'success' : result?.status === 'unavailable' ? 'default' : 'warning'}>
            {result?.status || 'unknown'}
          </Badge>
        </div>
        {result?.error && (
          <p className="text-xs text-surface-400 mt-1 truncate">{result.error}</p>
        )}
        {result?.status === 'success' && result?.data && (
          <div className="mt-2 text-xs text-surface-400 space-y-0.5">
            {Object.entries(result.data).slice(0, 6).map(([key, val]) => (
              <p key={key}>
                <span className="text-surface-500">{key.replace(/_/g, ' ')}:</span>{' '}
                {String(val)}
              </p>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export function AnalyzePage() {
  const [inputType, setInputType] = useState<string>('url');
  const [inputValue, setInputValue] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ThreatAnalysis | null>(null);
  const [error, setError] = useState('');
  const [aiResult, setAiResult] = useState<AIAnalysis | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState('');

  async function handleAnalyze() {
    if (!inputValue.trim()) return;
    setLoading(true);
    setError('');
    setResult(null);
    setAiResult(null);
    setAiError('');
    try {
      const analysis = await threatService.analyze({
        input_type: inputType as any,
        input_value: inputValue.trim(),
      });
      setResult(analysis);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleAIAnalyze() {
    if (!result) return;
    setAiLoading(true);
    setAiError('');
    setAiResult(null);
    try {
      const ai = await aiService.runAIAnalysis(result.id);
      setAiResult(ai);
    } catch (err) {
      setAiError(getErrorMessage(err));
    } finally {
      setAiLoading(false);
    }
  }

  function getIndicators(analysis: ThreatAnalysis): Array<{ type: string; severity: string; description: string; detail?: string }> {
    const indicators: any[] = [];
    if (analysis.evidence) {
      const ev = analysis.evidence as any;
      if (ev.risk_flags) {
        for (const flag of ev.risk_flags) {
          indicators.push({ type: flag, severity: 'medium', description: `Risk flag: ${flag}` });
        }
      }
    }
    if (analysis.provider_results) {
      for (const [name, pr] of Object.entries(analysis.provider_results)) {
        const r = pr as any;
        if (r?.status === 'success' && r?.data) {
          const d = r.data as any;
          if (d.malicious && d.malicious > 0) {
            indicators.push({ type: `${name}_malicious`, severity: 'high', description: `Detected by ${d.malicious} vendor(s) on ${name}` });
          }
          if (d.abuse_confidence_score && d.abuse_confidence_score > 0) {
            indicators.push({ type: `${name}_abuse`, severity: d.abuse_confidence_score >= 50 ? 'high' : 'medium', description: `Abuse confidence: ${d.abuse_confidence_score}%` });
          }
        }
      }
    }
    return indicators;
  }

  const indicators = result ? getIndicators(result) : [];

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white">Threat Analysis</h1>
        <p className="text-surface-400 mt-1">Analyze URLs, domains, IPs, and file hashes for potential threats</p>
      </div>

      <Card padding="lg">
        <div className="flex items-center gap-4 mb-6">
          <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center">
            <Search className="w-5 h-5 text-brand-400" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">New Analysis</h2>
            <p className="text-surface-400 text-sm">Select input type and enter a value to analyze</p>
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">
          {INPUT_OPTIONS.map((opt) => {
            const Icon = opt.icon;
            const isActive = inputType === opt.type;
            return (
              <button
                key={opt.type}
                onClick={() => setInputType(opt.type)}
                className={`flex flex-col items-center gap-2 p-4 rounded-xl border transition-colors ${
                  isActive
                    ? 'border-brand-500/50 bg-brand-500/10 text-brand-400'
                    : 'border-surface-800 bg-surface-900 text-surface-400 hover:border-surface-600'
                }`}
              >
                <Icon className="w-6 h-6" />
                <span className="text-sm font-medium">{opt.label}</span>
                <span className="text-xs opacity-60">{opt.description}</span>
              </button>
            );
          })}
        </div>

        <div className="flex gap-3">
          <input
            type="text"
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            placeholder={
              inputType === 'url' ? 'https://example.com' :
              inputType === 'domain' ? 'example.com' :
              inputType === 'ip' ? '8.8.8.8' :
              'Enter MD5, SHA1, or SHA256 hash'
            }
            onKeyDown={(e) => e.key === 'Enter' && handleAnalyze()}
            className="flex-1 px-4 py-2.5 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 focus:outline-none focus:ring-2 focus:ring-brand-500 focus:border-transparent"
          />
          <Button variant="primary" onClick={handleAnalyze} disabled={loading || !inputValue.trim()}>
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
            {loading ? 'Analyzing...' : 'Analyze'}
          </Button>
        </div>
      </Card>

      {error && <Alert variant="error">{error}</Alert>}



      {loading && (
        <Card padding="lg">
          <div className="flex items-center justify-center gap-3 py-8">
            <Loader2 className="w-6 h-6 animate-spin text-brand-400" />
            <span className="text-surface-400">Running analysis...</span>
          </div>
        </Card>
      )}

      {result && !loading && (
        <>
          <Card padding="lg">
            <div className="flex items-center justify-between mb-6">
              <div className="flex items-center gap-4">
                <div className={`w-10 h-10 rounded-xl flex items-center justify-center ${
                  result.risk_level === 'high' ? 'bg-danger-600/20' :
                  result.risk_level === 'medium' ? 'bg-warning-600/20' :
                  'bg-success-600/20'
                }`}>
                  {result.risk_level === 'high' ? <AlertTriangle className="w-5 h-5 text-danger-400" /> :
                   result.risk_level === 'medium' ? <AlertTriangle className="w-5 h-5 text-warning-400" /> :
                   <CheckCircle2 className="w-5 h-5 text-success-400" />}
                </div>
                <div>
                  <h2 className="text-lg font-semibold text-white">Analysis Results</h2>
                  <p className="text-surface-400 text-sm">{result.normalized_input || result.input_value}</p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <ConfidenceBadge confidence={result.confidence} />
                <RiskLevelBadge level={result.risk_level} score={result.risk_score} />
              </div>
            </div>

            {result.duration_ms != null && (
              <div className="flex items-center gap-4 mb-4 text-xs text-surface-500">
                <span>Duration: {result.duration_ms}ms</span>
                <span>Status: {result.analysis_status}</span>
                {result.sources_checked && (
                  <span>Sources: {result.sources_checked.length}</span>
                )}
              </div>
            )}

            {result.error_message && (
              <Alert variant="error">{result.error_message ?? ''}</Alert>
            )}

            {result.summary && (
              <div className="p-4 rounded-lg bg-surface-900/50 border border-surface-800 mb-6">
                <div className="flex items-center gap-2 mb-2">
                  <FileText className="w-4 h-4 text-surface-400" />
                  <span className="text-sm font-medium text-surface-300">Summary</span>
                </div>
                <p className="text-sm text-surface-400">{result.summary}</p>
              </div>
            )}

            {indicators.length > 0 && (
              <div className="mb-6">
                <h3 className="text-sm font-medium text-surface-300 mb-3">Risk Indicators ({indicators.length})</h3>
                <div className="space-y-2">
                  {indicators.map((ind, i) => (
                    <div key={i} className="flex items-start gap-3 p-3 rounded-lg bg-surface-900/50 border border-surface-800">
                      <div className={`mt-0.5 w-2 h-2 rounded-full flex-shrink-0 ${
                        ind.severity === 'high' ? 'bg-danger-500' :
                        ind.severity === 'medium' ? 'bg-warning-500' : 'bg-info-500'
                      }`} />
                      <div>
                        <p className="text-sm text-surface-200">{ind.description}</p>
                        {ind.detail && <p className="text-xs text-surface-400 mt-0.5">{ind.detail}</p>}
                      </div>
                      <Badge variant={SEVERITY_COLORS[ind.severity] || 'info'}>{ind.severity}</Badge>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>

          {result.provider_results && Object.keys(result.provider_results).length > 0 && (
            <Card padding="lg">
              <div className="flex items-center gap-4 mb-4">
                <div className="w-10 h-10 rounded-xl bg-surface-800 flex items-center justify-center">
                  <Network className="w-5 h-5 text-surface-400" />
                </div>
                <h2 className="text-lg font-semibold text-white">Provider Results</h2>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {Object.entries(result.provider_results).map(([name, pr]) => (
                  <ProviderResultCard key={name} name={name} result={pr} />
                ))}
              </div>
            </Card>
          )}

          <Card padding="lg">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-4">
                <div className="w-10 h-10 rounded-xl bg-surface-800 flex items-center justify-center">
                  <Cpu className="w-5 h-5 text-brand-400" />
                </div>
                <div>
                  <h2 className="text-lg font-semibold text-white">AI Threat Analyst</h2>
                  <p className="text-surface-400 text-xs">AI interpretation of the deterministic analysis</p>
                </div>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={handleAIAnalyze}
                disabled={aiLoading || aiResult?.status === 'completed'}
              >
                {aiLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Cpu className="w-4 h-4" />}
                {aiLoading ? 'Analyzing...' : aiResult ? 'Re-analyze' : 'Run AI Analysis'}
              </Button>
            </div>

            {aiError && <Alert variant="error">{aiError}</Alert>}

            {aiLoading && (
              <div className="flex items-center justify-center gap-3 py-6">
                <Loader2 className="w-5 h-5 animate-spin text-brand-400" />
                <span className="text-surface-400 text-sm">AI threat analyst is analyzing...</span>
              </div>
            )}

            {aiResult && !aiLoading && (
              <>
                {aiResult.status === 'error' && (
                  <Alert variant="error">
                    {aiResult.error_message || 'AI analysis failed'}
                    {aiResult.error_category && <span className="block text-xs mt-1 opacity-70">Category: {aiResult.error_category}</span>}
                  </Alert>
                )}

                {aiResult.status === 'completed' && aiResult.summary && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-lg bg-surface-900/50 border border-surface-800">
                      <div className="flex items-center gap-2 mb-2">
                        <Cpu className="w-4 h-4 text-brand-400" />
                        <span className="text-sm font-medium text-surface-300">AI Summary</span>
                      </div>
                      <p className="text-sm text-surface-400">{aiResult.summary}</p>
                    </div>

                    {aiResult.risk_explanation && (
                      <div className="p-4 rounded-lg bg-surface-900/50 border border-surface-800">
                        <div className="flex items-center gap-2 mb-2">
                          <AlertTriangle className="w-4 h-4 text-warning-400" />
                          <span className="text-sm font-medium text-surface-300">Risk Explanation</span>
                        </div>
                        <p className="text-sm text-surface-400">{aiResult.risk_explanation}</p>
                      </div>
                    )}

                    {aiResult.key_findings && aiResult.key_findings.length > 0 && (
                      <div>
                        <h4 className="text-sm font-medium text-surface-300 mb-2">Key Findings</h4>
                        <ul className="space-y-1.5">
                          {aiResult.key_findings.map((f, i) => (
                            <li key={i} className="flex items-start gap-2 text-sm text-surface-400">
                              <span className="text-brand-400 mt-0.5">*</span>
                              {f}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {aiResult.recommended_actions && aiResult.recommended_actions.length > 0 && (
                      <div>
                        <h4 className="text-sm font-medium text-surface-300 mb-2">Recommended Actions</h4>
                        <ul className="space-y-1.5">
                          {aiResult.recommended_actions.map((a, i) => (
                            <li key={i} className="flex items-start gap-2 text-sm text-surface-400">
                              <Lightbulb className="w-4 h-4 text-warning-400 mt-0.5 flex-shrink-0" />
                              {a}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {aiResult.uncertainties && aiResult.uncertainties.length > 0 && (
                      <div>
                        <h4 className="text-sm font-medium text-surface-300 mb-2">Uncertainties</h4>
                        <ul className="space-y-1.5">
                          {aiResult.uncertainties.map((u, i) => (
                            <li key={i} className="flex items-start gap-2 text-sm text-surface-400">
                              <HelpCircle className="w-4 h-4 text-surface-500 mt-0.5 flex-shrink-0" />
                              {u}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {aiResult.confidence_explanation && (
                      <div className="p-3 rounded-lg bg-surface-900/30 border border-surface-800/50">
                        <p className="text-xs text-surface-500">{aiResult.confidence_explanation}</p>
                      </div>
                    )}

                    <div className="flex items-center gap-3 text-xs text-surface-500 pt-2 border-t border-surface-800">
                      {aiResult.model && <span>Model: {aiResult.model}</span>}
                      {aiResult.provider && <span>Provider: {aiResult.provider}</span>}
                      {aiResult.duration_ms != null && <span>Duration: {aiResult.duration_ms}ms</span>}
                      {aiResult.token_usage && aiResult.token_usage.total_tokens != null && (
                        <span>Tokens: {aiResult.token_usage.total_tokens}</span>
                      )}
                    </div>
                  </div>
                )}
              </>
            )}
          </Card>
        </>
      )}
    </div>
  );
}
