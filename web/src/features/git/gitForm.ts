import type { GitLFSRules, GitRules, Role } from '../../api/types';

const MIB = 1 << 20;

/** n / unit when n is a positive number, else null (an unset limit uses the gateway's). */
function positive(n: number | undefined, unit: number): number | null {
  return n !== undefined && n > 0 ? n / unit : null;
}

/** Form values of a git access profile. Durations are seconds. */
export interface GitProfileFormValues {
  alias: string;
  description?: string;
  repos: string[];
  write: boolean;
  branches: string[];
  protected_branches: string[];
  tags: string[];
  allow_delete: boolean;
  allow_force_push: boolean;
  thin_push_bases: boolean;
  /** Git LFS opt-in (ADR-0065). Off unless set. */
  lfs_enabled: boolean;
  /** Per-profile object size limit in MiB; empty or 0 uses the gateway's limit. */
  lfs_max_object_mib: number | null;
  /** Per-profile batch limit per channel; empty or 0 uses the gateway's limit. */
  lfs_max_batches: number | null;
  approvals_required: number;
  default_duration: number;
  max_duration: number;
}

export const GIT_PROFILE_DEFAULTS: GitProfileFormValues = {
  alias: '',
  description: '',
  repos: [],
  write: false,
  branches: [],
  protected_branches: ['main', 'master'],
  tags: [],
  allow_delete: false,
  allow_force_push: false,
  thin_push_bases: false,
  lfs_enabled: false,
  lfs_max_object_mib: null,
  lfs_max_batches: null,
  approvals_required: 1,
  default_duration: 3600,
  max_duration: 8 * 3600,
};

/** Request body for creating or updating a git access profile. */
export function toGitProfileInput(v: GitProfileFormValues, base?: GitRules) {
  // A role edit replaces the whole git block, so start from the stored one: fields this form does not
  // know about survive a save.
  const git: GitRules = { ...base, repos: v.repos };
  delete git.lfs;
  delete git.push;
  delete git.thin_push_bases;
  // Like the git block, the lfs block starts from the stored one so its unknown subfields survive a save.
  const maxObject = Math.round((v.lfs_max_object_mib ?? 0) * MIB);
  const maxBatches = v.lfs_max_batches ?? 0;
  const lfs: GitLFSRules = { ...base?.lfs, enabled: v.lfs_enabled };
  if (maxObject > 0) {
    lfs.max_object_bytes = maxObject;
  } else {
    delete lfs.max_object_bytes;
  }
  if (maxBatches > 0) {
    lfs.max_batches = maxBatches;
  } else {
    delete lfs.max_batches;
  }
  // Only enabled is left in lfs when the form sets nothing and the stored block has no other subfields:
  // then the block is omitted, as before.
  if (Object.keys(lfs).length > 1 || v.lfs_enabled) {
    git.lfs = lfs;
  }
  if (v.write) {
    git.push = {
      branches: v.branches,
      protected_branches: v.protected_branches,
      tags: v.tags,
      allow_delete: v.allow_delete,
      allow_force_push: v.allow_force_push,
    };
    git.thin_push_bases = v.thin_push_bases;
  }
  return {
    alias: v.alias.trim(),
    description: (v.description ?? '').trim(),
    capabilities: v.write ? ['git-read', 'git-write'] : ['git-read'],
    git,
    approvals_required: v.approvals_required,
    default_duration: v.default_duration,
    max_duration: v.max_duration,
  };
}

export function gitProfileFormValues(r: Role): GitProfileFormValues {
  const push = r.git?.push;
  return {
    alias: r.alias,
    description: r.description ?? '',
    repos: r.git?.repos ?? [],
    write: (r.capabilities ?? []).includes('git-write'),
    branches: push?.branches ?? [],
    protected_branches: push?.protected_branches ?? [],
    tags: push?.tags ?? [],
    allow_delete: push?.allow_delete ?? false,
    allow_force_push: push?.allow_force_push ?? false,
    thin_push_bases: r.git?.thin_push_bases ?? false,
    lfs_enabled: r.git?.lfs?.enabled ?? false,
    lfs_max_object_mib: positive(r.git?.lfs?.max_object_bytes, MIB),
    lfs_max_batches: positive(r.git?.lfs?.max_batches, 1),
    approvals_required: r.approvals_required ?? 1,
    default_duration: r.default_duration,
    max_duration: r.max_duration,
  };
}

/** Whether a profile opted into Git LFS (downloads with git-read, uploads with git-write). */
export function lfsSummary(r: Pick<Role, 'capabilities' | 'git'>): string {
  if (!r.git?.lfs?.enabled) {
    return 'Off';
  }
  return (r.capabilities ?? []).includes('git-write') ? 'Download and upload' : 'Download';
}

/** One-line summary of what a profile may push, for tables. */
export function pushSummary(r: Pick<Role, 'capabilities' | 'git'>): string {
  if (!(r.capabilities ?? []).includes('git-write')) {
    return 'Read only';
  }
  const p = r.git?.push ?? {};
  const parts = [`Branches: ${(p.branches ?? []).join(' ') || 'none'}`];
  if ((p.protected_branches ?? []).length > 0) {
    parts.push(`Protected: ${(p.protected_branches ?? []).join(' ')}`);
  }
  if ((p.tags ?? []).length > 0) {
    parts.push(`Tags: ${(p.tags ?? []).join(' ')}`);
  }
  if (p.allow_delete) {
    parts.push('Deletes allowed');
  }
  if (p.allow_force_push) {
    parts.push('Force-push allowed');
  }
  return parts.join(' · ');
}
