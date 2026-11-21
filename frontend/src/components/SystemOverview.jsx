import React from 'react';
import { Cpu, HardDrive, Database, ArrowUpCircle, ArrowDownCircle } from 'lucide-react';
import MetricCard from './MetricCard';
import { formatByteRate, formatBytes, THRESHOLDS } from '../utils/formatters';

export default function SystemOverview({ metrics }) {
  if (!metrics) {
    return (
      <div className="system-overview-empty">
        <p>No system telemetry available. Please ensure the local collector agent is running.</p>
      </div>
    );
  }

  return (
    <section className="system-overview-section">
      <div className="section-header">
        <h2 className="section-title">System Overview</h2>
        <span className="section-pill">Live Telemetry (5s interval)</span>
      </div>

      <div className="metrics-grid">
        {/* 1. CPU Usage */}
        <MetricCard
          title="CPU Usage"
          value={metrics.cpu_percent}
          unit="%"
          metricType="cpu"
          thresholdWarning={THRESHOLDS.cpu.warning}
          thresholdCritical={THRESHOLDS.cpu.critical}
          icon={Cpu}
          accentColor="#38bdf8"
        />

        {/* 2. RAM Usage */}
        <MetricCard
          title="RAM Usage"
          value={metrics.ram_percent}
          unit="%"
          metricType="ram"
          thresholdWarning={THRESHOLDS.ram.warning}
          thresholdCritical={THRESHOLDS.ram.critical}
          icon={Database}
          accentColor="#818cf8"
        />

        {/* 3. Disk Usage */}
        <MetricCard
          title="Disk Usage"
          value={metrics.disk_percent}
          unit="%"
          metricType="disk"
          thresholdWarning={THRESHOLDS.disk.warning}
          thresholdCritical={THRESHOLDS.disk.critical}
          icon={HardDrive}
          accentColor="#34d399"
        />

        {/* 4. Network Upload */}
        <MetricCard
          title="Network Upload"
          value={formatByteRate(metrics.net_upload_rate)}
          unit=""
          icon={ArrowUpCircle}
          accentColor="#c084fc"
          secondaryStats={[
            { label: 'Cumulative Sent', value: formatBytes(metrics.net_bytes_sent) },
          ]}
        />

        {/* 5. Network Download */}
        <MetricCard
          title="Network Download"
          value={formatByteRate(metrics.net_download_rate)}
          unit=""
          icon={ArrowDownCircle}
          accentColor="#22d3ee"
          secondaryStats={[
            { label: 'Cumulative Recv', value: formatBytes(metrics.net_bytes_recv) },
          ]}
        />
      </div>
    </section>
  );
}
