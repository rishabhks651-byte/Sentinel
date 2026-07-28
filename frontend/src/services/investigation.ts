import { apiGet, apiPost, apiPut, apiDelete } from '../lib/api';
import type {
  Investigation,
  InvestigationCreate,
  InvestigationUpdate,
  InvestigationList,
  InvestigationNote,
  InvestigationNoteCreate,
  InvestigationAnalysis,
  InvestigationAnalysisAdd,
} from '../types/investigation';

export const investigationService = {
  async create(request: InvestigationCreate): Promise<Investigation> {
    return apiPost<Investigation>('/investigations', request);
  },

  async list(params?: {
    page?: number;
    page_size?: number;
    title?: string;
    status?: string;
    priority?: string;
    tags?: string;
    risk_level?: string;
    date_from?: string;
    date_to?: string;
  }): Promise<InvestigationList> {
    return apiGet<InvestigationList>('/investigations', params);
  },

  async get(id: string): Promise<Investigation> {
    return apiGet<Investigation>(`/investigations/${id}`);
  },

  async update(id: string, request: InvestigationUpdate): Promise<Investigation> {
    return apiPut<Investigation>(`/investigations/${id}`, request);
  },

  async delete(id: string): Promise<void> {
    return apiDelete<void>(`/investigations/${id}`);
  },

  async addNote(investigationId: string, request: InvestigationNoteCreate): Promise<InvestigationNote> {
    return apiPost<InvestigationNote>(`/investigations/${investigationId}/notes`, request);
  },

  async updateNote(investigationId: string, noteId: string, content: string): Promise<InvestigationNote> {
    return apiPut<InvestigationNote>(`/investigations/${investigationId}/notes/${noteId}`, { content });
  },

  async deleteNote(investigationId: string, noteId: string): Promise<void> {
    return apiDelete<void>(`/investigations/${investigationId}/notes/${noteId}`);
  },

  async addAnalysis(investigationId: string, request: InvestigationAnalysisAdd): Promise<InvestigationAnalysis> {
    return apiPost<InvestigationAnalysis>(`/investigations/${investigationId}/analyses`, request);
  },

  async removeAnalysis(investigationId: string, analysisId: string): Promise<void> {
    return apiDelete<void>(`/investigations/${investigationId}/analyses/${analysisId}`);
  },

  async addTag(investigationId: string, tag: string): Promise<Investigation> {
    return apiPost<Investigation>(`/investigations/${investigationId}/tags`, { tag });
  },

  async removeTag(investigationId: string, tag: string): Promise<Investigation> {
    return apiDelete<Investigation>(`/investigations/${investigationId}/tags/${encodeURIComponent(tag)}`);
  },
};
