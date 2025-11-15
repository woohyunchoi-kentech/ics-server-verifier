/**
 * RAW 값 Reveal 모달 컴포넌트
 */

import React, { useState } from 'react';
import { RevealByNonceResponse } from '../types/reveal';
import './RevealRawModal.css';

interface RevealRawModalProps {
  isOpen: boolean;
  data: RevealByNonceResponse | null;
  onClose: () => void;
}

export const RevealRawModal: React.FC<RevealRawModalProps> = ({
  isOpen,
  data,
  onClose,
}) => {
  const [copied, setCopied] = useState(false);

  if (!isOpen || !data) return null;

  /**
   * 클립보드에 복사
   */
  const handleCopy = () => {
    const text = `
Sensor: ${data.sensor}
Timestamp: ${data.ts}
Raw Value: ${data.raw_value}
Scaled Value: ${data.scaled_value}
Commitment: ${data.commitment}
Nonce: ${data.nonce}
Verified: ${data.verified ? '✅' : '❌'}
    `.trim();

    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }).catch(err => {
      console.error('Failed to copy:', err);
      alert('Failed to copy to clipboard');
    });
  };

  /**
   * 모달 외부 클릭 시 닫기
   */
  const handleOverlayClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.target === e.currentTarget) {
      onClose();
    }
  };

  return (
    <div className="reveal-modal-overlay" onClick={handleOverlayClick}>
      <div className="reveal-modal">
        <div className="reveal-modal-header">
          <h2>RAW Value Reveal – {data.sensor}</h2>
          <button
            className="reveal-modal-close"
            onClick={onClose}
            aria-label="Close modal"
          >
            ✕
          </button>
        </div>

        <div className="reveal-modal-body">
          <div className="reveal-field">
            <span className="reveal-field-label">Timestamp:</span>
            <span className="reveal-field-value">{data.ts}</span>
          </div>

          <div className="reveal-field reveal-field-highlight">
            <span className="reveal-field-label">Raw Value:</span>
            <span className="reveal-field-value raw-value">{data.raw_value}</span>
          </div>

          <div className="reveal-field">
            <span className="reveal-field-label">Scaled Value:</span>
            <span className="reveal-field-value">{data.scaled_value}</span>
          </div>

          <div className="reveal-field">
            <span className="reveal-field-label">Commitment:</span>
            <span className="reveal-field-value commitment">
              {data.commitment}
            </span>
          </div>

          <div className="reveal-field">
            <span className="reveal-field-label">Nonce:</span>
            <span className="reveal-field-value nonce">
              {data.nonce}
            </span>
          </div>

          <div className="reveal-field">
            <span className="reveal-field-label">Verified:</span>
            <span className={`reveal-field-value badge ${data.verified ? 'success' : 'error'}`}>
              {data.verified ? '✅ Verified' : '❌ Failed'}
            </span>
          </div>
        </div>

        <div className="reveal-modal-footer">
          <button
            className="btn btn-secondary"
            onClick={handleCopy}
          >
            {copied ? '✓ Copied!' : '📋 Copy'}
          </button>
          <button
            className="btn btn-primary"
            onClick={onClose}
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
