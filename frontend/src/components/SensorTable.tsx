/**
 * 센서 모니터링 테이블 컴포넌트 (Reveal 버튼 포함)
 */

import React, { useState } from 'react';
import { SensorRow, RevealByNonceResponse } from '../types/reveal';
import { RevealRawModal } from './RevealRawModal';
import { useRevealApi } from '../hooks/useRevealApi';
import { getCurrentUser, canViewRawValues } from '../utils/auth';
import './SensorTable.css';

interface SensorTableProps {
  data: SensorRow[];
  onRefresh?: () => void;
}

export const SensorTable: React.FC<SensorTableProps> = ({ data, onRefresh }) => {
  const [selectedReveal, setSelectedReveal] = useState<RevealByNonceResponse | null>(null);
  const [loadingNonce, setLoadingNonce] = useState<string | null>(null);
  const { getByNonce, error } = useRevealApi();

  const currentUser = getCurrentUser();
  const canReveal = canViewRawValues(currentUser);

  /**
   * Reveal 버튼 클릭 핸들러
   */
  const handleRevealClick = async (row: SensorRow) => {
    if (!canReveal) {
      alert('You do not have permission to view RAW values.');
      return;
    }

    setLoadingNonce(row.nonce);

    try {
      const revealData = await getByNonce(row.sensor, row.nonce);
      if (revealData) {
        setSelectedReveal(revealData);
      } else if (error) {
        alert(`Failed to reveal RAW value: ${error}`);
      }
    } finally {
      setLoadingNonce(null);
    }
  };

  /**
   * 모달 닫기
   */
  const handleCloseModal = () => {
    setSelectedReveal(null);
  };

  /**
   * 날짜 포맷팅
   */
  const formatDate = (timestamp: string) => {
    try {
      const date = new Date(timestamp);
      return date.toLocaleString('ko-KR', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return timestamp;
    }
  };

  return (
    <>
      <div className="sensor-table-container">
        <div className="sensor-table-header">
          <h2>Sensor Monitoring</h2>
          {onRefresh && (
            <button className="btn btn-refresh" onClick={onRefresh}>
              ↻ Refresh
            </button>
          )}
        </div>

        <table className="sensor-table">
          <thead>
            <tr>
              <th>Sensor</th>
              <th>Timestamp</th>
              <th>Scaled Value</th>
              <th>Result</th>
              <th>Nonce</th>
              {canReveal && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {data.length === 0 ? (
              <tr>
                <td colSpan={canReveal ? 6 : 5} className="text-center">
                  No data available
                </td>
              </tr>
            ) : (
              data.map((row) => (
                <tr key={row.id}>
                  <td className="sensor-id">{row.sensor}</td>
                  <td>{formatDate(row.timestamp)}</td>
                  <td className="scaled-value">{row.scaled_value}</td>
                  <td>
                    <span className={`badge ${row.result === 'SUCCESS' ? 'success' : 'error'}`}>
                      {row.result === 'SUCCESS' ? '✅ SUCCESS' : '❌ FAIL'}
                    </span>
                  </td>
                  <td className="nonce">{row.nonce.substring(0, 16)}...</td>
                  {canReveal && (
                    <td>
                      <button
                        className="btn btn-reveal"
                        onClick={() => handleRevealClick(row)}
                        disabled={loadingNonce === row.nonce}
                      >
                        {loadingNonce === row.nonce ? '⏳' : '🔓 RAW'}
                      </button>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>

        {!canReveal && data.length > 0 && (
          <div className="permission-notice">
            ℹ️ You need admin or operator role to view RAW values
          </div>
        )}
      </div>

      <RevealRawModal
        isOpen={!!selectedReveal}
        data={selectedReveal}
        onClose={handleCloseModal}
      />
    </>
  );
};
