/**
 * Reveal API 사용을 위한 커스텀 Hook
 */

import { useState, useCallback } from 'react';
import {
  revealByNonce,
  fetchLatestRaw,
  fetchRevealStats,
  fetchSensorList,
  RevealApiError,
} from '../services/revealApi';
import {
  RevealByNonceResponse,
  RevealLatestResponse,
  RevealStatsResponse,
  SensorListResponse,
} from '../types/reveal';
import { getApiKey } from '../utils/auth';

interface UseRevealApiState {
  loading: boolean;
  error: string | null;
}

/**
 * Reveal API Hook
 */
export function useRevealApi() {
  const [state, setState] = useState<UseRevealApiState>({
    loading: false,
    error: null,
  });

  const apiKey = getApiKey();

  /**
   * 특정 nonce로 RAW 값 조회
   */
  const getByNonce = useCallback(
    async (sensor: string, nonce: string): Promise<RevealByNonceResponse | null> => {
      if (!apiKey) {
        setState({ loading: false, error: 'API key not found. Please login.' });
        return null;
      }

      setState({ loading: true, error: null });

      try {
        const data = await revealByNonce(sensor, nonce, apiKey);
        setState({ loading: false, error: null });
        return data;
      } catch (error) {
        const errorMessage = error instanceof RevealApiError
          ? error.message
          : 'Failed to fetch RAW value';

        console.error('[useRevealApi] Error in getByNonce:', error);
        setState({ loading: false, error: errorMessage });
        return null;
      }
    },
    [apiKey]
  );

  /**
   * 최근 N개 RAW 값 조회
   */
  const getLatest = useCallback(
    async (sensor: string, limit: number = 20): Promise<RevealLatestResponse | null> => {
      if (!apiKey) {
        setState({ loading: false, error: 'API key not found. Please login.' });
        return null;
      }

      setState({ loading: true, error: null });

      try {
        const data = await fetchLatestRaw(sensor, limit, apiKey);
        setState({ loading: false, error: null });
        return data;
      } catch (error) {
        const errorMessage = error instanceof RevealApiError
          ? error.message
          : 'Failed to fetch latest RAW values';

        console.error('[useRevealApi] Error in getLatest:', error);
        setState({ loading: false, error: errorMessage });
        return null;
      }
    },
    [apiKey]
  );

  /**
   * 통계 조회
   */
  const getStats = useCallback(
    async (): Promise<RevealStatsResponse | null> => {
      if (!apiKey) {
        setState({ loading: false, error: 'API key not found. Please login.' });
        return null;
      }

      setState({ loading: true, error: null });

      try {
        const data = await fetchRevealStats(apiKey);
        setState({ loading: false, error: null });
        return data;
      } catch (error) {
        const errorMessage = error instanceof RevealApiError
          ? error.message
          : 'Failed to fetch stats';

        console.error('[useRevealApi] Error in getStats:', error);
        setState({ loading: false, error: errorMessage });
        return null;
      }
    },
    [apiKey]
  );

  /**
   * 센서 목록 조회
   */
  const getSensors = useCallback(
    async (): Promise<SensorListResponse | null> => {
      if (!apiKey) {
        setState({ loading: false, error: 'API key not found. Please login.' });
        return null;
      }

      setState({ loading: true, error: null });

      try {
        const data = await fetchSensorList(apiKey);
        setState({ loading: false, error: null });
        return data;
      } catch (error) {
        const errorMessage = error instanceof RevealApiError
          ? error.message
          : 'Failed to fetch sensor list';

        console.error('[useRevealApi] Error in getSensors:', error);
        setState({ loading: false, error: errorMessage });
        return null;
      }
    },
    [apiKey]
  );

  /**
   * 에러 초기화
   */
  const clearError = useCallback(() => {
    setState(prev => ({ ...prev, error: null }));
  }, []);

  return {
    loading: state.loading,
    error: state.error,
    getByNonce,
    getLatest,
    getStats,
    getSensors,
    clearError,
  };
}
