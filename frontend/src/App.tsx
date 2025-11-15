/**
 * ICS 센서 모니터링 App - RAW Reveal 기능 통합 예시
 */

import React, { useState, useEffect } from 'react';
import { SensorTable } from './components/SensorTable';
import { RawViewerPage } from './pages/RawViewerPage';
import { SensorRow, User, UserRole } from './types/reveal';
import { setCurrentUser, getCurrentUser } from './utils/auth';
import './App.css';

type Tab = 'monitoring' | 'raw-viewer';

function App() {
  const [activeTab, setActiveTab] = useState<Tab>('monitoring');
  const [sensorData, setSensorData] = useState<SensorRow[]>([]);
  const [currentUser, setUser] = useState<User | null>(null);

  /**
   * 초기화: 사용자 로드
   */
  useEffect(() => {
    const user = getCurrentUser();
    if (user) {
      setUser(user);
    } else {
      // 개발 환경: 기본 admin 사용자 설정
      const devUser: User = {
        id: 'dev_user_1',
        username: 'admin',
        role: UserRole.ADMIN,
        token: 'dev_admin_key_12345',
      };
      setCurrentUser(devUser);
      setUser(devUser);
    }
  }, []);

  /**
   * 센서 데이터 로드 (Mock 데이터 또는 API 호출)
   */
  useEffect(() => {
    loadSensorData();
  }, []);

  const loadSensorData = async () => {
    // Mock 데이터 (실제 환경에서는 API 호출)
    const mockData: SensorRow[] = [
      {
        id: '1',
        sensor: 'DM-FT03',
        timestamp: new Date().toISOString(),
        ts: Date.now() / 1000,
        scaled_value: 206794,
        nonce: '0A33E54FCECEBB26DE6EEC90',
        result: 'SUCCESS',
        verified: true,
      },
      {
        id: '2',
        sensor: 'DM-PIT01',
        timestamp: new Date(Date.now() - 5000).toISOString(),
        ts: (Date.now() - 5000) / 1000,
        scaled_value: 943,
        nonce: '02FA3087BC1D573D85E921B3',
        result: 'SUCCESS',
        verified: true,
      },
      {
        id: '3',
        sensor: 'DM-FT03',
        timestamp: new Date(Date.now() - 10000).toISOString(),
        ts: (Date.now() - 10000) / 1000,
        scaled_value: 205123,
        nonce: '1B44F65GDFDCC37EF7FD01A1',
        result: 'FAIL',
        verified: false,
      },
    ];

    // 실제 API 호출 예시:
    // const response = await fetch(`${process.env.REACT_APP_API_BASE_URL}/api/v1/sensors`);
    // const data = await response.json();
    // setSensorData(data);

    setSensorData(mockData);
  };

  /**
   * 탭 전환
   */
  const handleTabChange = (tab: Tab) => {
    setActiveTab(tab);
  };

  return (
    <div className="app">
      <header className="app-header">
        <div className="header-content">
          <h1>🏭 ICS Sensor Monitoring Dashboard</h1>
          {currentUser && (
            <div className="user-info">
              <span className="username">{currentUser.username}</span>
              <span className={`role-badge ${currentUser.role}`}>
                {currentUser.role.toUpperCase()}
              </span>
            </div>
          )}
        </div>

        <nav className="app-nav">
          <button
            className={`nav-tab ${activeTab === 'monitoring' ? 'active' : ''}`}
            onClick={() => handleTabChange('monitoring')}
          >
            📊 Monitoring
          </button>
          <button
            className={`nav-tab ${activeTab === 'raw-viewer' ? 'active' : ''}`}
            onClick={() => handleTabChange('raw-viewer')}
          >
            🔍 RAW 조회
          </button>
        </nav>
      </header>

      <main className="app-main">
        {activeTab === 'monitoring' && (
          <div className="tab-content">
            <SensorTable data={sensorData} onRefresh={loadSensorData} />
          </div>
        )}

        {activeTab === 'raw-viewer' && (
          <div className="tab-content">
            <RawViewerPage />
          </div>
        )}
      </main>

      <footer className="app-footer">
        <p>
          ICS Bulletproof Server © 2025 | RAW Reveal Feature Enabled |{' '}
          <a href="/docs/REVEAL_API_SPEC.md" target="_blank" rel="noopener noreferrer">
            API Docs
          </a>
        </p>
      </footer>
    </div>
  );
}

export default App;
