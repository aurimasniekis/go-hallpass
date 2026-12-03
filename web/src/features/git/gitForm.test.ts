import { describe, expect, it } from 'vitest';

import type { Role } from '../../api/types';
import {
  GIT_PROFILE_DEFAULTS,
  gitProfileFormValues,
  lfsSummary,
  pushSummary,
  toGitProfileInput,
} from './gitForm';
import { presetFor } from './presets';

describe('git profile form', () => {
  it('sends read-only profiles without push rules', () => {
    const body = toGitProfileInput({ ...GIT_PROFILE_DEFAULTS, alias: ' acme-read ', repos: ['acme/*'] });
    expect(body).toEqual({
      alias: 'acme-read',
      description: '',
      capabilities: ['git-read'],
      git: { repos: ['acme/*'] },
      approvals_required: 1,
      default_duration: 3600,
      max_duration: 28800,
    });
  });

  it('sends push rules with git-write and round-trips them', () => {
    const values = {
      ...GIT_PROFILE_DEFAULTS,
      alias: 'acme-push',
      repos: ['acme/{api,web}'],
      write: true,
      branches: ['agent/**'],
      tags: ['v*-rc.*'],
      allow_delete: true,
      thin_push_bases: true,
    };
    const body = toGitProfileInput(values);
    expect(body.capabilities).toEqual(['git-read', 'git-write']);
    expect(body.git.push).toEqual({
      branches: ['agent/**'],
      protected_branches: ['main', 'master'],
      tags: ['v*-rc.*'],
      allow_delete: true,
      allow_force_push: false,
    });
    expect(body.git.thin_push_bases).toBe(true);
    const role = {
      ...body,
      id: 'rol_1',
      server_id: 's',
      remote_user: 'git',
      recording_mode: 'mandatory',
      enabled: true,
      version: 3,
    } as Role;
    expect(gitProfileFormValues(role)).toEqual({ ...values, description: '' });
    expect(pushSummary(role)).toBe(
      'Branches: agent/** · Protected: main master · Tags: v*-rc.* · Deletes allowed',
    );
    expect(pushSummary({ capabilities: ['git-read'], git: { repos: ['x'] } })).toBe('Read only');
  });

  it('does not send thin_push_bases without write', () => {
    const body = toGitProfileInput({
      ...GIT_PROFILE_DEFAULTS,
      alias: 'ro',
      repos: ['a/b'],
      thin_push_bases: true,
    });
    expect(body.git.thin_push_bases).toBeUndefined();
  });

  it('keeps Git LFS off unless it is switched on', () => {
    const body = toGitProfileInput({ ...GIT_PROFILE_DEFAULTS, alias: 'a', repos: ['a/b'] });
    expect(body.git.lfs).toBeUndefined();
    expect(lfsSummary({ capabilities: ['git-read'], git: { repos: ['a/b'] } })).toBe('Off');
  });

  it('sends and round-trips git.lfs with limits', () => {
    const values = {
      ...GIT_PROFILE_DEFAULTS,
      alias: 'lfs',
      repos: ['a/b'],
      write: true,
      branches: ['agent/**'],
      lfs_enabled: true,
      lfs_max_object_mib: 512,
      lfs_max_batches: 8,
    };
    const body = toGitProfileInput(values);
    expect(body.git.lfs).toEqual({ enabled: true, max_object_bytes: 512 * 1048576, max_batches: 8 });
    const role = { ...body, id: 'rol_1', version: 1 } as unknown as Role;
    expect(gitProfileFormValues(role)).toMatchObject({
      lfs_enabled: true,
      lfs_max_object_mib: 512,
      lfs_max_batches: 8,
    });
    expect(lfsSummary(role)).toBe('Download and upload');
    expect(lfsSummary({ capabilities: ['git-read'], git: { repos: ['a'], lfs: { enabled: true } } })).toBe(
      'Download',
    );
  });

  it('drops limits that are cleared and keeps an explicit off', () => {
    const base = { repos: ['a/b'], lfs: { enabled: true, max_batches: 8, max_object_bytes: 2097152 } };
    const body = toGitProfileInput(
      { ...GIT_PROFILE_DEFAULTS, alias: 'a', repos: ['a/b'], lfs_enabled: false },
      base,
    );
    expect(body.git.lfs).toBeUndefined();
    const kept = toGitProfileInput(
      { ...GIT_PROFILE_DEFAULTS, alias: 'a', repos: ['a/b'], lfs_enabled: false, lfs_max_batches: 4 },
      base,
    );
    expect(kept.git.lfs).toEqual({ enabled: false, max_batches: 4 });
  });

  it('keeps unknown git.lfs subfields when LFS is off and no limits are set', () => {
    const base = {
      repos: ['a/b'],
      lfs: { enabled: true, future_lfs_field: { keep: 'me' } },
    } as unknown as Role['git'];
    const body = toGitProfileInput(
      { ...GIT_PROFILE_DEFAULTS, alias: 'a', repos: ['a/b'], lfs_enabled: false },
      base,
    );
    expect(body.git.lfs).toEqual({ enabled: false, future_lfs_field: { keep: 'me' } });
  });

  it('preserves git fields the form does not edit when saving', () => {
    const base = {
      repos: ['a/b'],
      thin_push_bases: true,
      push: { branches: ['x'], allow_force_push: true },
      lfs: { enabled: true, max_object_bytes: 1572864 },
      future_field: { keep: 'me' },
    } as unknown as Role['git'];
    const role = { capabilities: ['git-read', 'git-write'], git: base } as Role;
    const values = gitProfileFormValues({ ...role, alias: 'a', default_duration: 60, max_duration: 60 });
    const body = toGitProfileInput({ ...values, repos: ['a/b', 'c/d'] }, base);
    expect(body.git).toMatchObject({
      repos: ['a/b', 'c/d'],
      future_field: { keep: 'me' },
      lfs: { enabled: true, max_object_bytes: 1572864 },
    });
  });

  it('recognizes preset hosts', () => {
    expect(presetFor('GitHub.com')?.name).toBe('GitHub');
    expect(presetFor('git.example.com')).toBeUndefined();
  });
});
