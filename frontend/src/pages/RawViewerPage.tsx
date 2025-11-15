/**
 * RAW 값 조회 페이지
 */

import React, { useState, useEffect } from 'react';
import { RevealItem } from '../types/reveal';
import { useRevealApi } from '../hooks/useRevealApi';
import { getCurrentUser, canViewRawValues } from '../utils/auth';
import './RawViewerPage.css';

export const RawViewerPage: React.FC = () => {
  const [sensors, setSensors] = useState<string[]>([]);
  const [selectedSensor, setSelectedSensor] = useState<string>('');
  const [limit, setLimit] = useState<number>(20);
  const [rawData, setRawData] = useState<RevealItem[]>([]);
  const [copiedRow, setCopiedRow] = useState<string | null>(null);

  const { loading, error, getLatest, getSensors } = useRevealApi();

  const currentUser = getCurrentUser();
  const canView = canViewRawValues(currentUser);

  /**
   * 센서 목록 로드
   */
  useEffect(() => {
    if (!canView) return;

    const loadSensors = async () => {
      const data = await getSensors();
      if (data && data.sensors.length > 0) {
        setSensors(data.sensors);
        setSelectedSensor(data.sensors[0]);
      }
    };

    loadSensors();
  }, [canView, getSensors]);

  /**
   * RAW 값 조회
   */
  const handleFetchRaw = async () => {
    if (!selectedSensor) {
      alert('Please select a sensor');
      return;
    }

    const data = await getLatest(selectedSensor, limit);
    if (data) {
      setRawData(data.items);
    }
  };

  /**
   * 행 데이터 클립보드 복사
   */
  const handleCopyRow = (item: RevealItem) => {
    const text = `Sensor: ${item.sensor}, TS: ${item.ts}, Raw: ${item.raw_value}, Scaled: ${item.scaled_value}, Nonce: ${item.nonce}`;

    navigator.clipboard.writeText(text).then(() => {
      setCopiedRow(item.nonce);
      setTimeout(() => setCopiedRow(null), 2000);
    }).catch(err => {
      console.error('Failed to copy:', err);
    });
  };

  /**
   * 날짜 포맷팅
   */
  const formatDate = (isoDate: string) => {
    try {
      const date = new Date(isoDate);
      return date.toLocaleString('ko-KR', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return isoDate;
    }
  };

  /**
   * 권한 없음 화면
   */
  if (!canView) {
    return (
      <div className="raw-viewer-page">
        <div className="permission-denied">
          <h2>🔒 Access Denied</h2>
          <p>You need admin or operator role to view RAW values.</p>
          <p>Please contact your administrator.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="raw-viewer-page">
      <div className="raw-viewer-header">
        <h1>RAW Value Viewer</h1>
        <p>View recent RAW values for selected sensor</p>
      </div>

      <div className="raw-viewer-controls">
        <div className="control-group">
          <label htmlFor="sensor-select">Sensor:</label>
          <select
            id="sensor-select"
            value={selectedSensor}
            onChange={(e) => setSelectedSensor(e.target.value)}
            disabled={loading}
          >
            {sensors.length === 0 ? (
              <option value="">No sensors available</option>
            ) : (
              sensors.map((sensor) => (
                <option key={sensor} value={sensor}>
                  {sensor}
                </option>
              ))
            )}
          </select>
        </div>

        <div className="control-group">
          <label htmlFor="limit-select">Limit:</label>
          <select
            id="limit-select"
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
            disabled={loading}
          >
            <option value="10">10</option>
            <option value="20">20</option>
            <option value="50">50</option>
            <option value="100">100</option>
          </select>
        </div>

        <button
          className="btn btn-fetch"
          onClick={handleFetchRaw}
          disabled={loading || !selectedSensor}
        >
          {loading ? '⏳ Loading...' : '🔍 Fetch RAW Values'}
        </button>
      </div>

      {error && (
        <div className="error-message">
          ❌ {error}
        </div>
      )}

      {rawData.length > 0 && (
        <div className="raw-data-table-container">
          <h2>
            Latest {rawData.length} RAW Values for {selectedSensor}
          </h2>

          <table className="raw-data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Raw Value</th>
                <th>Scaled Value</th>
                <th>Commitment</th>
                <th>Verified</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rawData.map((item) => (
                <tr key={item.nonce}>
                  <td>{formatDate(item.ts)}</td>
                  <td className="raw-value">{item.raw_value}</td>
                  <td className="scaled-value">{item.scaled_value}</td>
                  <td className="commitment">{item.commitment.substring(0, 20)}...</td>
                  <td>
                    <span className={`badge ${item.verified ? 'success' : 'error'}`}>
                      {item.verified ? '✅' : '❌'}
                    </span>
                  </td>
                  <td>
                    <button
                      className="btn btn-copy-small"
                      onClick={() => handleCopyRow(item)}
                    >
                      {copiedRow === item.nonce ? '✓' : '📋'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {!loading && rawData.length === 0 && selectedSensor && (
        <div className="no-data-message">
          📊 No RAW data available. Click "Fetch RAW Values" to load data.
        </div>
      )}
    </div>
  );
};
