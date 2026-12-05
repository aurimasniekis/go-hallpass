import { useQuery } from '@tanstack/react-query';
import { Card } from 'antd';

import { egressQueryOptions } from '../../api/queries';
import type { Egress } from '../../api/types';
import { KeyValueGrid } from '../../ds/KeyValueGrid';
import { ErrorState, LoadingState } from '../../ds/states';
import { StatusBadge, type StatusTone } from '../../ds/StatusBadge';
import { formatDateTime } from '../../lib/format';
import { usePermissions } from '../../lib/usePermissions';

const RESULT_TONE: Record<string, StatusTone> = {
  applied: 'success',
  unchanged: 'success',
  rejected: 'error',
  refused: 'warning',
};

function Ranges({ values }: { values: readonly string[] | null }) {
  if (!values || values.length === 0) {
    return <>None</>;
  }
  return (
    <span className="hp-mono">
      {values.map((v) => (
        <div key={v}>{v}</div>
      ))}
    </span>
  );
}

function ReloadStatus({ reload }: { reload: Egress['reload'] }) {
  return (
    <KeyValueGrid
      items={[
        {
          key: 'result',
          label: 'Last reload',
          value: reload.last_result ? (
            <StatusBadge tone={RESULT_TONE[reload.last_result] ?? 'neutral'}>
              {reload.last_result}
            </StatusBadge>
          ) : (
            'No reload since start'
          ),
        },
        {
          key: 'at',
          label: 'Last attempt',
          value: reload.last_attempt_at ? formatDateTime(reload.last_attempt_at) : '—',
        },
        {
          key: 'applied',
          label: 'Last applied',
          value: reload.last_applied_at ? formatDateTime(reload.last_applied_at) : '—',
        },
        { key: 'loaded', label: 'Loaded at start', value: formatDateTime(reload.loaded_at) },
        { key: 'generation', label: 'Generation', value: reload.generation },
        { key: 'attempts', label: 'Reload attempts', value: reload.attempt },
        ...(reload.last_error
          ? [
              {
                key: 'error',
                label: 'Last error',
                span: 'full' as const,
                value: <code className="hp-mono">{reload.last_error}</code>,
              },
            ]
          : []),
      ]}
    />
  );
}

/**
 * Settings → System: the egress policy the running gateway enforces and how the last configuration reload went
 * (ADR-0069). Read-only: the lists live in the configuration file (ADR-0059); a reload is `systemctl reload hallpass`
 * or `hallpass reload` on the host.
 */
export function EgressCard() {
  const { can } = usePermissions();
  const allowed = can('inventory.address.read');
  const egress = useQuery({ ...egressQueryOptions(), enabled: allowed });
  return (
    <Card title="Egress policy" size="small">
      <p className="hp-card-intro">
        The ranges the gateway may connect to, as the running process holds them. They come from the
        configuration file and cannot be changed here; edit the file, then run{' '}
        <code className="hp-mono">hallpass reload</code>.
      </p>
      {!allowed ? (
        <p style={{ margin: 0 }}>Needs the inventory.address.read permission.</p>
      ) : egress.isPending ? (
        <LoadingState />
      ) : egress.isError ? (
        <ErrorState error={egress.error} onRetry={() => void egress.refetch()} />
      ) : (
        <>
          <ReloadStatus reload={egress.data.reload} />
          <KeyValueGrid
            columns={3}
            items={[
              {
                key: 'allow',
                label: 'Servers: allowed ranges',
                value: <Ranges values={egress.data.allow_cidrs} />,
              },
              {
                key: 'special',
                label: 'Servers: special ranges re-allowed',
                value: <Ranges values={egress.data.allow_special_cidrs} />,
              },
              {
                key: 'src',
                label: 'Source addresses',
                value: <Ranges values={egress.data.source_addresses} />,
              },
              {
                key: 'lfs',
                label: 'Git LFS: allowed ranges',
                value: <Ranges values={egress.data.git_lfs.allow_cidrs} />,
              },
              {
                key: 'lfss',
                label: 'Git LFS: special ranges re-allowed',
                value: <Ranges values={egress.data.git_lfs.allow_special_cidrs} />,
              },
              {
                key: 'api',
                label: egress.data.api_proxy.enabled
                  ? 'API proxy: allowed ranges'
                  : 'API proxy (off): configured ranges',
                value: <Ranges values={egress.data.api_proxy.allow_cidrs} />,
              },
              {
                key: 'apis',
                label: 'API proxy: special ranges re-allowed',
                value: <Ranges values={egress.data.api_proxy.allow_special_cidrs} />,
              },
            ]}
          />
        </>
      )}
    </Card>
  );
}
