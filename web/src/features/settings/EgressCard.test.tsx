import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { Egress } from '../../api/types';
import { makeMe } from '../../test/fixtures';
import { mockApi, on, renderInRouter } from '../requests/testHelpers';
import { EgressCard } from './EgressCard';

afterEach(() => {
  vi.restoreAllMocks();
});

const base: Egress = {
  allow_cidrs: ['198.51.100.0/24'],
  allow_special_cidrs: [],
  source_addresses: ['203.0.113.1'],
  git_lfs: { enabled: true, allow_cidrs: ['0.0.0.0/0', '::/0'], allow_special_cidrs: [] },
  api_proxy: { enabled: false, allow_cidrs: ['192.0.2.0/24'], allow_special_cidrs: [] },
  reload: {
    generation: 1,
    attempt: 0,
    loaded_at: '2026-12-05T10:00:00Z',
    last_attempt_at: null,
    last_result: null,
    last_error: null,
    last_applied_at: null,
  },
};

describe('<EgressCard>', () => {
  it('shows the current ranges and that no reload has happened', async () => {
    mockApi(
      on('GET', '/api/v1/me', makeMe({ permissions: ['inventory.address.read'] })),
      on('GET', '/api/v1/system/egress', base),
    );
    renderInRouter(<EgressCard />);
    expect(await screen.findByText('198.51.100.0/24')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.1')).toBeInTheDocument();
    expect(screen.getByText('No reload since start')).toBeInTheDocument();
    expect(screen.getByText('API proxy (off): configured ranges')).toBeInTheDocument();
  });

  it("shows the last result and a rejected reload's error class and key path", async () => {
    mockApi(
      on('GET', '/api/v1/me', makeMe({ permissions: ['inventory.address.read'] })),
      on('GET', '/api/v1/system/egress', {
        ...base,
        reload: {
          ...base.reload,
          generation: 2,
          attempt: 2,
          last_attempt_at: '2026-12-05T11:00:00Z',
          last_result: 'rejected',
          last_error: 'restart_required: ssh.dial_timeout',
          last_applied_at: '2026-12-05T10:30:00Z',
        },
      }),
    );
    renderInRouter(<EgressCard />);
    expect(await screen.findByText('rejected')).toBeInTheDocument();
    expect(screen.getByText('restart_required: ssh.dial_timeout')).toBeInTheDocument();
  });

  it('asks for the permission instead of calling the API', async () => {
    const seen = mockApi(on('GET', '/api/v1/me', makeMe({ permissions: ['system.read'] })));
    renderInRouter(<EgressCard />);
    expect(await screen.findByText(/Needs the inventory.address.read permission/)).toBeInTheDocument();
    expect(seen.some((r) => r.url.includes('/system/egress'))).toBe(false);
  });
});
