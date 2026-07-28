import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { FolderOpen, Plus, Search, Tag, FileText, MessageSquare, Activity, AlertTriangle, ChevronLeft, ChevronRight, Loader2, X, Trash2, Download, Eye } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Alert } from '../components/ui/Alert';
import { investigationService } from '../services/investigation';
import { reportService } from '../services/report';
import { getErrorMessage } from '../lib/api';
import type { Investigation } from '../types/investigation';

const STATUS_COLORS: Record<string, 'warning' | 'info' | 'success' | 'default'> = {
  open: 'warning',
  monitoring: 'info',
  resolved: 'success',
  archived: 'default',
};

const PRIORITY_COLORS: Record<string, 'danger' | 'warning' | 'info' | 'default'> = {
  critical: 'danger',
  high: 'danger',
  medium: 'warning',
  low: 'info',
};

function formatDate(dateStr: string) {
  return new Date(dateStr).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function InvestigationCard({ inv, onSelect }: { inv: Investigation; onSelect: (id: string) => void }) {
  return (
    <div
      onClick={() => onSelect(inv.id)}
      className="flex items-start gap-4 p-4 rounded-lg bg-surface-900/50 border border-surface-800 hover:border-surface-600 cursor-pointer transition-colors"
    >
      <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center flex-shrink-0">
        <FolderOpen className="w-5 h-5 text-brand-400" />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 mb-1">
          <span className="text-sm font-medium text-surface-200 truncate">{inv.title}</span>
          <Badge variant={STATUS_COLORS[inv.status] || 'default'} size="sm">
            {inv.status}
          </Badge>
          <Badge variant={PRIORITY_COLORS[inv.priority] || 'default'} size="sm">
            {inv.priority}
          </Badge>
        </div>
        {inv.description && (
          <p className="text-xs text-surface-400 line-clamp-1 mb-1.5">{inv.description}</p>
        )}
        <div className="flex items-center gap-3 text-xs text-surface-500">
          <span>{formatDate(inv.last_activity_at)}</span>
          {inv.notes && <span className="flex items-center gap-1"><MessageSquare className="w-3 h-3" />{inv.notes.length}</span>}
          {inv.analyses && <span className="flex items-center gap-1"><Activity className="w-3 h-3" />{inv.analyses.length}</span>}
          {inv.tags && inv.tags.length > 0 && (
            <span className="flex items-center gap-1 flex-wrap">
              {inv.tags.slice(0, 3).map(t => (
                <span key={t} className="px-1.5 py-0.5 rounded bg-surface-800 text-surface-400">#{t}</span>
              ))}
              {inv.tags.length > 3 && <span className="text-surface-600">+{inv.tags.length - 3}</span>}
            </span>
          )}
        </div>
      </div>
      <ChevronRight className="w-4 h-4 text-surface-600 flex-shrink-0 mt-1" />
    </div>
  );
}

export function InvestigationsPage() {
  const navigate = useNavigate();
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selected, setSelected] = useState<Investigation | null>(null);
  const [detailTab, setDetailTab] = useState<'overview' | 'notes' | 'analyses' | 'reports'>('overview');

  // Filters
  const [searchTitle, setSearchTitle] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  const [filterPriority, setFilterPriority] = useState('');
  const filterTags = '';

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [createTitle, setCreateTitle] = useState('');
  const [createDesc, setCreateDesc] = useState('');
  const [createPriority, setCreatePriority] = useState('medium');
  const [creating, setCreating] = useState(false);

  // Notes
  const [noteContent, setNoteContent] = useState('');
  const [addingNote, setAddingNote] = useState(false);

  // Analysis association
  const [analysisId, setAnalysisId] = useState('');
  const [analysisLabel, setAnalysisLabel] = useState('');
  const [addingAnalysis, setAddingAnalysis] = useState(false);

  const pageSize = 20;

  useEffect(() => {
    loadInvestigations();
  }, [page, filterStatus, filterPriority]);

  async function loadInvestigations() {
    setLoading(true);
    setError('');
    try {
      const data = await investigationService.list({
        page,
        page_size: pageSize,
        title: searchTitle || undefined,
        status: filterStatus || undefined,
        priority: filterPriority || undefined,
        tags: filterTags || undefined,
      });
      setInvestigations(data.items);
      setTotal(data.total);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  function handleSearch() {
    setPage(1);
    loadInvestigations();
  }

  async function handleSelect(id: string) {
    setSelectedId(id);
    try {
      const inv = await investigationService.get(id);
      setSelected(inv);
      setDetailTab('overview');
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleCreate() {
    if (!createTitle.trim()) return;
    setCreating(true);
    try {
      const inv = await investigationService.create({
        title: createTitle.trim(),
        description: createDesc.trim() || null,
        priority: createPriority,
      });
      setShowCreate(false);
      setCreateTitle('');
      setCreateDesc('');
      setCreatePriority('medium');
      loadInvestigations();
      handleSelect(inv.id);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleAddNote() {
    if (!noteContent.trim() || !selectedId) return;
    setAddingNote(true);
    try {
      await investigationService.addNote(selectedId, { content: noteContent.trim() });
      setNoteContent('');
      const inv = await investigationService.get(selectedId);
      setSelected(inv);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setAddingNote(false);
    }
  }

  async function handleDeleteNote(noteId: string) {
    if (!selectedId) return;
    try {
      await investigationService.deleteNote(selectedId, noteId);
      const inv = await investigationService.get(selectedId);
      setSelected(inv);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleAddAnalysis() {
    if (!analysisId.trim() || !selectedId) return;
    setAddingAnalysis(true);
    try {
      await investigationService.addAnalysis(selectedId, {
        analysis_id: analysisId.trim(),
        label: analysisLabel.trim() || null,
      });
      setAnalysisId('');
      setAnalysisLabel('');
      const inv = await investigationService.get(selectedId);
      setSelected(inv);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setAddingAnalysis(false);
    }
  }

  async function handleRemoveAnalysis(aId: string) {
    if (!selectedId) return;
    try {
      await investigationService.removeAnalysis(selectedId, aId);
      const inv = await investigationService.get(selectedId);
      setSelected(inv);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleDeleteInvestigation() {
    if (!selectedId) return;
    try {
      await investigationService.delete(selectedId);
      setSelectedId(null);
      setSelected(null);
      loadInvestigations();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleAddTag(tag: string) {
    if (!selectedId || !tag.trim()) return;
    try {
      await investigationService.addTag(selectedId, tag.trim());
      const inv = await investigationService.get(selectedId);
      setSelected(inv);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  async function handleRemoveTag(tag: string) {
    if (!selectedId) return;
    try {
      const resp = await fetch(`/api/v1/investigations/${selectedId}/tags/${encodeURIComponent(tag)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${window.localStorage.getItem('access_token')}` },
      });
      if (resp.ok) {
        const inv = await investigationService.get(selectedId);
        setSelected(inv);
      }
    } catch {
      // ignore
    }
  }

  async function handleStatusChange(newStatus: string) {
    if (!selectedId) return;
    try {
      await investigationService.update(selectedId, { status: newStatus });
      const inv = await investigationService.get(selectedId);
      setSelected(inv);
      loadInvestigations();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  }

  const [reports, setReports] = useState<any[]>([]);
  const [loadingReports, setLoadingReports] = useState(false);

  useEffect(() => {
    if (selectedId && detailTab === 'reports') {
      loadReports();
    }
  }, [selectedId, detailTab]);

  async function loadReports() {
    if (!selected?.analyses?.length) return;
    setLoadingReports(true);
    try {
      const allReports: any[] = [];
      for (const a of selected.analyses) {
        const data = await reportService.listByAnalysis(a.analysis_id);
        allReports.push(...data.items.map(r => ({ ...r, analysisLabel: a.label || a.analysis_id })));
      }
      setReports(allReports);
    } catch {
      // ignore
    } finally {
      setLoadingReports(false);
    }
  }

  const totalPages = Math.ceil(total / pageSize);

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Investigations</h1>
          <p className="text-surface-400 mt-1">Manage threat investigations and analysis workspaces</p>
        </div>
        <Button variant="primary" onClick={() => setShowCreate(!showCreate)}>
          <Plus className="w-4 h-4" />
          New Investigation
        </Button>
      </div>

      {error && <Alert variant="error">{error}</Alert>}

      {showCreate && (
        <Card padding="lg">
          <h2 className="text-lg font-semibold text-white mb-4">Create Investigation</h2>
          <div className="space-y-4">
            <Input
              label="Title"
              value={createTitle}
              onChange={(e) => setCreateTitle(e.target.value)}
              placeholder="Investigation title"
            />
            <Input
              label="Description"
              value={createDesc}
              onChange={(e) => setCreateDesc(e.target.value)}
              placeholder="Brief description (optional)"
            />
            <div>
              <label className="block text-sm font-medium text-surface-300 mb-1.5">Priority</label>
              <select
                value={createPriority}
                onChange={(e) => setCreatePriority(e.target.value)}
                className="w-full rounded-lg border border-surface-600 bg-surface-900 px-3 py-2 text-sm text-surface-100 focus:outline-none focus:ring-2 focus:ring-brand-500"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div className="flex gap-2">
              <Button variant="primary" onClick={handleCreate} disabled={creating || !createTitle.trim()}>
                {creating ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                Create
              </Button>
              <Button variant="ghost" onClick={() => setShowCreate(false)}>Cancel</Button>
            </div>
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* List */}
        <div className="xl:col-span-1 space-y-4">
          <Card padding="md">
            <div className="flex gap-2 mb-4">
              <input
                type="text"
                value={searchTitle}
                onChange={(e) => setSearchTitle(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                placeholder="Search investigations..."
                className="flex-1 px-3 py-1.5 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500"
              />
              <Button variant="secondary" size="sm" onClick={handleSearch}>
                <Search className="w-4 h-4" />
              </Button>
            </div>
            <div className="flex gap-2 flex-wrap">
              <select
                value={filterStatus}
                onChange={(e) => { setFilterStatus(e.target.value); setPage(1); }}
                className="flex-1 min-w-[100px] rounded-lg border border-surface-600 bg-surface-900 px-2 py-1.5 text-xs text-surface-100 focus:outline-none focus:ring-2 focus:ring-brand-500"
              >
                <option value="">All status</option>
                <option value="open">Open</option>
                <option value="monitoring">Monitoring</option>
                <option value="resolved">Resolved</option>
                <option value="archived">Archived</option>
              </select>
              <select
                value={filterPriority}
                onChange={(e) => { setFilterPriority(e.target.value); setPage(1); }}
                className="flex-1 min-w-[100px] rounded-lg border border-surface-600 bg-surface-900 px-2 py-1.5 text-xs text-surface-100 focus:outline-none focus:ring-2 focus:ring-brand-500"
              >
                <option value="">All priority</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </Card>

          <div className="space-y-2">
            {loading ? (
              <Card padding="lg">
                <div className="flex items-center justify-center py-8">
                  <Loader2 className="w-6 h-6 animate-spin text-brand-400" />
                </div>
              </Card>
            ) : investigations.length === 0 ? (
              <Card padding="lg">
                <div className="flex flex-col items-center justify-center py-8 text-surface-500">
                  <FolderOpen className="w-12 h-12 mb-3 opacity-50" />
                  <p className="text-sm">No investigations yet</p>
                  <p className="text-xs mt-1">Create your first investigation to get started</p>
                </div>
              </Card>
            ) : (
              investigations.map(inv => (
                <InvestigationCard
                  key={inv.id}
                  inv={inv}
                  onSelect={handleSelect}
                />
              ))
            )}
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-between text-sm text-surface-500">
              <span>Page {page} of {totalPages}</span>
              <div className="flex gap-2">
                <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page <= 1}
                  className="p-1.5 rounded-lg hover:bg-surface-800 disabled:opacity-50">
                  <ChevronLeft className="w-4 h-4" />
                </button>
                <button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page >= totalPages}
                  className="p-1.5 rounded-lg hover:bg-surface-800 disabled:opacity-50">
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Detail */}
        <div className="xl:col-span-2">
          {!selected ? (
            <Card padding="lg">
              <div className="flex flex-col items-center justify-center py-16 text-surface-500">
                <FolderOpen className="w-16 h-16 mb-4 opacity-30" />
                <p className="text-lg font-medium">Select an investigation</p>
                <p className="text-sm mt-1">Choose an investigation from the list to view details</p>
              </div>
            </Card>
          ) : (
            <Card padding="lg">
              <div className="flex items-start justify-between mb-6">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-2">
                    <h2 className="text-xl font-semibold text-white truncate">{selected.title}</h2>
                    <Badge variant={STATUS_COLORS[selected.status] || 'default'}>{selected.status}</Badge>
                    <Badge variant={PRIORITY_COLORS[selected.priority] || 'default'}>{selected.priority}</Badge>
                  </div>
                  {selected.description && (
                    <p className="text-sm text-surface-400">{selected.description}</p>
                  )}
                  <div className="flex items-center gap-4 mt-3 text-xs text-surface-500">
                    <span>Created {formatDate(selected.created_at)}</span>
                    <span>Updated {formatDate(selected.updated_at)}</span>
                    <span>Activity {formatDate(selected.last_activity_at)}</span>
                  </div>
                  {selected.tags && selected.tags.length > 0 && (
                    <div className="flex items-center gap-1.5 mt-3 flex-wrap">
                      {selected.tags.map(t => (
                        <span key={t} className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface-800 text-xs text-surface-300">
                          #{t}
                          <button onClick={() => handleRemoveTag(t)} className="hover:text-surface-100">
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-2 ml-4">
                  <select
                    value={selected.status}
                    onChange={(e) => handleStatusChange(e.target.value)}
                    className="rounded-lg border border-surface-600 bg-surface-900 px-2 py-1.5 text-xs text-surface-100 focus:outline-none focus:ring-2 focus:ring-brand-500"
                  >
                    <option value="open">Open</option>
                    <option value="monitoring">Monitoring</option>
                    <option value="resolved">Resolved</option>
                    <option value="archived">Archived</option>
                  </select>
                  <Button variant="danger" size="sm" onClick={handleDeleteInvestigation}>
                    <Trash2 className="w-4 h-4" />
                  </Button>
                </div>
              </div>

              {/* Tabs */}
              <div className="flex border-b border-surface-700 mb-6">
                {(['overview', 'notes', 'analyses', 'reports'] as const).map(tab => (
                  <button
                    key={tab}
                    onClick={() => setDetailTab(tab)}
                    className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors capitalize ${
                      detailTab === tab
                        ? 'border-brand-500 text-brand-400'
                        : 'border-transparent text-surface-500 hover:text-surface-300'
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>

              {/* Tab content */}
              {detailTab === 'overview' && (
                <div className="space-y-4">
                  <div className="p-4 rounded-lg bg-surface-900/50 border border-surface-800">
                    <div className="flex items-center gap-2 mb-3">
                      <AlertTriangle className="w-4 h-4 text-warning-400" />
                      <span className="text-sm font-medium text-surface-300">Investigation Information</span>
                    </div>
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <span className="text-surface-500">Status</span>
                        <p className="text-surface-200 capitalize">{selected.status}</p>
                      </div>
                      <div>
                        <span className="text-surface-500">Priority</span>
                        <p className="text-surface-200 capitalize">{selected.priority}</p>
                      </div>
                      <div>
                        <span className="text-surface-500">Notes</span>
                        <p className="text-surface-200">{selected.notes?.length || 0}</p>
                      </div>
                      <div>
                        <span className="text-surface-500">Analyses</span>
                        <p className="text-surface-200">{selected.analyses?.length || 0}</p>
                      </div>
                    </div>
                  </div>

                  {/* Tags */}
                  <div>
                    <div className="flex items-center gap-2 mb-3">
                      <Tag className="w-4 h-4 text-surface-400" />
                      <span className="text-sm font-medium text-surface-300">Tags</span>
                    </div>
                    <div className="flex items-center gap-2 flex-wrap">
                      {selected.tags?.map(t => (
                        <span key={t} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-surface-800 text-xs text-surface-300">
                          #{t}
                          <button onClick={() => handleRemoveTag(t)} className="hover:text-surface-100">
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                      <input
                        type="text"
                        placeholder="Add tag..."
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' && (e.target as HTMLInputElement).value) {
                            handleAddTag((e.target as HTMLInputElement).value);
                            (e.target as HTMLInputElement).value = '';
                          }
                        }}
                        className="px-2 py-1 rounded bg-surface-900 border border-surface-700 text-xs text-surface-200 placeholder-surface-500 focus:outline-none focus:ring-1 focus:ring-brand-500"
                      />
                    </div>
                  </div>
                </div>
              )}

              {detailTab === 'notes' && (
                <div className="space-y-4">
                  <div className="flex gap-2">
                    <textarea
                      value={noteContent}
                      onChange={(e) => setNoteContent(e.target.value)}
                      placeholder="Add a note... (user notes are not evidence)"
                      rows={3}
                      className="flex-1 px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 resize-none"
                    />
                    <Button variant="primary" size="sm" onClick={handleAddNote} disabled={addingNote || !noteContent.trim()}>
                      {addingNote ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                    </Button>
                  </div>
                  <div className="text-xs text-surface-500 flex items-center gap-1">
                    <MessageSquare className="w-3 h-3" />
                    User notes are marked clearly and are not treated as threat evidence
                  </div>
                  <div className="space-y-2">
                    {(!selected.notes || selected.notes.length === 0) ? (
                      <p className="text-sm text-surface-500 text-center py-4">No notes yet</p>
                    ) : (
                      selected.notes.map(note => (
                        <div key={note.id} className="p-3 rounded-lg bg-surface-900/50 border border-surface-800">
                          <div className="flex items-center justify-between mb-1">
                            <div className="flex items-center gap-2">
                              <Badge variant="default" size="sm">USER NOTE</Badge>
                              <span className="text-xs text-surface-500">{formatDate(note.created_at)}</span>
                            </div>
                            <button onClick={() => handleDeleteNote(note.id)} className="text-surface-500 hover:text-danger-400">
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                          <p className="text-sm text-surface-300 whitespace-pre-wrap">{note.content}</p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {detailTab === 'analyses' && (
                <div className="space-y-4">
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={analysisId}
                      onChange={(e) => setAnalysisId(e.target.value)}
                      placeholder="Analysis ID to associate..."
                      className="flex-1 px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500"
                    />
                    <input
                      type="text"
                      value={analysisLabel}
                      onChange={(e) => setAnalysisLabel(e.target.value)}
                      placeholder="Label (optional)"
                      className="w-32 px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500"
                    />
                    <Button variant="primary" size="sm" onClick={handleAddAnalysis} disabled={addingAnalysis || !analysisId.trim()}>
                      {addingAnalysis ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                    </Button>
                  </div>
                  <div className="space-y-2">
                    {(!selected.analyses || selected.analyses.length === 0) ? (
                      <p className="text-sm text-surface-500 text-center py-4">No analyses associated</p>
                    ) : (
                      selected.analyses.map(a => (
                        <div key={a.analysis_id} className="flex items-center justify-between p-3 rounded-lg bg-surface-900/50 border border-surface-800">
                          <div className="flex items-center gap-3 min-w-0">
                            <Activity className="w-4 h-4 text-surface-400 flex-shrink-0" />
                            <div>
                              <p className="text-sm text-surface-200 truncate">{a.label || a.analysis_id}</p>
                              <p className="text-xs text-surface-500">{formatDate(a.added_at)}</p>
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <Button variant="ghost" size="sm" onClick={() => navigate(`/analyze/${a.analysis_id}`)}>
                              <Eye className="w-4 h-4" />
                            </Button>
                            <Button variant="ghost" size="sm" onClick={() => handleRemoveAnalysis(a.analysis_id)}>
                              <X className="w-4 h-4" />
                            </Button>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {detailTab === 'reports' && (
                <div className="space-y-4">
                  {loadingReports ? (
                    <div className="flex items-center justify-center py-8">
                      <Loader2 className="w-5 h-5 animate-spin text-brand-400" />
                    </div>
                  ) : reports.length === 0 ? (
                    <div className="text-center py-8 text-surface-500">
                      <FileText className="w-12 h-12 mx-auto mb-3 opacity-50" />
                      <p className="text-sm">No reports generated yet</p>
                      <p className="text-xs mt-1">Generate a report from an associated analysis</p>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {reports.map(r => (
                        <div key={r.id} className="flex items-center justify-between p-3 rounded-lg bg-surface-900/50 border border-surface-800">
                          <div className="flex items-center gap-3">
                            <FileText className="w-4 h-4 text-brand-400" />
                            <div>
                              <p className="text-sm text-surface-200">Report v{r.version}</p>
                              <p className="text-xs text-surface-500">{r.analysisLabel} &middot; {formatDate(r.generated_at)}</p>
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <Button variant="ghost" size="sm" onClick={() => window.open(`/api/v1/reports/${r.id}/pdf`, '_blank')}>
                              <Download className="w-4 h-4" />
                            </Button>
                            <Button variant="ghost" size="sm" onClick={() => window.open(`/api/v1/reports/${r.id}/json`, '_blank')}>
                              <FileText className="w-4 h-4" />
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
