import React, { useMemo } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ReferenceLine,
} from 'recharts';
import { formatByteRate, formatTime, THRESHOLDS } from '../utils/formatters';

/**
 * Custom dark tooltip for Recharts
 */
function CustomTooltip({ active, payload, label }) {
  if (active && payload && payload.length) {
    return (
      <div className="custom-chart-tooltip">
        <p className="tooltip-time">{label}</p>
        <div className="tooltip-items">
          {payload.map((item, index) => (
            <div key={index} className="tooltip-row">
              <span className="tooltip-dot" style={{ backgroundColor: item.color }} />
              <span className="tooltip-label">{item.name}:</span>
              <span className="tooltip-value">
                {typeof item.value === 'number'
                  ? item.unit === '%'
                    ? `${item.value.toFixed(1)}%`
                    : formatByteRate(item.value)
                  : item.value}
              </span>
            </div>
          ))}
        </div>
      </div>
    );
  }
  return null;
}

export default function PerformanceCharts({ history, limit, onLimitChange }) {
  // Requirement 2: The API returns newest records first.
  // Reverse or sort ascending so the charts plot chronologically from left to right.
  const chartData = useMemo(() => {
    if (!history || !history.length) return [];
    return [...history]
      .reverse()
      .map((item) => ({
        ...item,
        formattedTime: formatTime(item.timestamp),
        // Convert to KB/s for network scaling if needed, or keep raw bytes/sec
        uploadRateKB: (item.net_upload_rate || 0) / 1024,
        downloadRateKB: (item.net_download_rate || 0) / 1024,
      }));
  }, [history]);

  if (!chartData.length) {
    return (
      <div className="charts-empty">
        <p>Awaiting historical telemetry data points...</p>
      </div>
    );
  }

  return (
    <section className="performance-charts-section">
      <div className="section-header">
        <div>
          <h2 className="section-title">Historical Performance</h2>
          <p className="section-desc">System resource utilization & network throughput over time</p>
        </div>

        <div className="chart-controls">
          <span className="controls-label">Window:</span>
          {[15, 30, 60].map((size) => (
            <button
              key={size}
              className={`limit-pill-btn ${limit === size ? 'active' : ''}`}
              onClick={() => onLimitChange(size)}
            >
              {size} pts
            </button>
          ))}
        </div>
      </div>

      <div className="charts-grid">
        {/* 1. CPU & RAM Utilization Chart */}
        <div className="chart-card">
          <div className="chart-card-header">
            <h3 className="chart-title">CPU & RAM Utilization</h3>
            <div className="chart-legend-custom">
              <span className="legend-item">
                <span className="legend-color" style={{ backgroundColor: '#38bdf8' }} />
                CPU (%)
              </span>
              <span className="legend-item">
                <span className="legend-color" style={{ backgroundColor: '#818cf8' }} />
                RAM (%)
              </span>
              <span className="legend-item">
                <span className="legend-color dashed" style={{ backgroundColor: '#ef4444' }} />
                Critical Threshold (85%)
              </span>
            </div>
          </div>

          <div className="chart-body">
            <ResponsiveContainer width="100%" height={260}>
              <LineChart data={chartData} margin={{ top: 10, right: 20, left: -10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" vertical={false} />
                <XAxis
                  dataKey="formattedTime"
                  stroke="#6b7280"
                  tick={{ fill: '#9ca3af', fontSize: 11 }}
                  tickLine={{ stroke: '#374151' }}
                />
                <YAxis
                  domain={[0, 100]}
                  stroke="#6b7280"
                  tick={{ fill: '#9ca3af', fontSize: 11 }}
                  tickLine={{ stroke: '#374151' }}
                  unit="%"
                />
                <Tooltip content={<CustomTooltip />} />
                {/* 85% Critical Threshold line */}
                <ReferenceLine
                  y={THRESHOLDS.cpu.critical}
                  stroke="#ef4444"
                  strokeDasharray="4 4"
                  label={{ value: '85% Alert', fill: '#ef4444', fontSize: 11, position: 'insideTopRight' }}
                />
                <Line
                  type="monotone"
                  dataKey="cpu_percent"
                  name="CPU"
                  unit="%"
                  stroke="#38bdf8"
                  strokeWidth={2.2}
                  dot={false}
                  activeDot={{ r: 5, fill: '#38bdf8' }}
                />
                <Line
                  type="monotone"
                  dataKey="ram_percent"
                  name="RAM"
                  unit="%"
                  stroke="#818cf8"
                  strokeWidth={2.2}
                  dot={false}
                  activeDot={{ r: 5, fill: '#818cf8' }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* 2. Network I/O Throughput Chart */}
        <div className="chart-card">
          <div className="chart-card-header">
            <h3 className="chart-title">Network Throughput (KB/s)</h3>
            <div className="chart-legend-custom">
              <span className="legend-item">
                <span className="legend-color" style={{ backgroundColor: '#c084fc' }} />
                Upload (KB/s)
              </span>
              <span className="legend-item">
                <span className="legend-color" style={{ backgroundColor: '#22d3ee' }} />
                Download (KB/s)
              </span>
            </div>
          </div>

          <div className="chart-body">
            <ResponsiveContainer width="100%" height={260}>
              <LineChart data={chartData} margin={{ top: 10, right: 20, left: -5, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" vertical={false} />
                <XAxis
                  dataKey="formattedTime"
                  stroke="#6b7280"
                  tick={{ fill: '#9ca3af', fontSize: 11 }}
                  tickLine={{ stroke: '#374151' }}
                />
                <YAxis
                  stroke="#6b7280"
                  tick={{ fill: '#9ca3af', fontSize: 11 }}
                  tickLine={{ stroke: '#374151' }}
                  tickFormatter={(val) => `${val.toFixed(0)}k`}
                />
                <Tooltip content={<CustomTooltip />} />
                <Line
                  type="monotone"
                  dataKey="uploadRateKB"
                  name="Upload"
                  unit=" KB/s"
                  stroke="#c084fc"
                  strokeWidth={2.2}
                  dot={false}
                  activeDot={{ r: 5, fill: '#c084fc' }}
                />
                <Line
                  type="monotone"
                  dataKey="downloadRateKB"
                  name="Download"
                  unit=" KB/s"
                  stroke="#22d3ee"
                  strokeWidth={2.2}
                  dot={false}
                  activeDot={{ r: 5, fill: '#22d3ee' }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </section>
  );
}
