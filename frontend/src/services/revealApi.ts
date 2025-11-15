/**
 * Reveal API 클라이언트
 */

import {
  RevealItem,
  RevealLatestResponse,
  RevealByNonceResponse,
  RevealStatsResponse,
  SensorListResponse,
} from '../types/reveal';

const BASE_URL = process.env.REACT_APP_API_BASE_URL || 'http://localhost:8085';

/**
 * API 에러 클래스
 */
export class RevealApiError extends Error {
  constructor(
    message: string,
    public status?: number,
    public detail?: string
  ) {
    super(message);
    this.name = 'RevealApiError';
  }
}

/**
 * API 호출 헬퍼 함수
 */
async function fetchWithAuth<T>(
  endpoint: string,
  apiKey: string,
  options?: RequestInit
): Promise<T> {
  try {
    const headers: HeadersInit = {
      'X-API-Key': apiKey,
      'Content-Type': 'application/json',
      ...options?.headers,
    };

    const response = await fetch(`${BASE_URL}${endpoint}`, {
      ...options,
      headers,
    });

    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      const detail = errorData.detail || response.statusText;

      if (response.status === 401) {
        throw new RevealApiError(
          'Authentication required. Please check your API key.',
          401,
          detail
        );
      }

      if (response.status === 403) {
        throw new RevealApiError(
          'Access denied. You do not have permission to view RAW values.',
          403,
          detail
        );
      }

      if (response.status === 404) {
        throw new RevealApiError(
          'Data not found.',
          404,
          detail
        );
      }

      throw new RevealApiError(
        `Server error: ${detail}`,
        response.status,
        detail
      );
    }

    return await response.json();
  } catch (error) {
    if (error instanceof RevealApiError) {
      throw error;
    }

    // Network errors
    console.error('[RevealAPI] Network error:', error);
    throw new RevealApiError(
      'Network error. Please check your connection and try again.',
      undefined,
      error instanceof Error ? error.message : 'Unknown error'
    );
  }
}

/**
 * 특정 nonce로 RAW 값 조회
 */
export async function revealByNonce(
  sensor: string,
  nonce: string,
  apiKey: string
): Promise<RevealByNonceResponse> {
  console.log(`[RevealAPI] Fetching RAW value for sensor=${sensor}, nonce=${nonce.substring(0, 12)}...`);

  const params = new URLSearchParams({
    sensor,
    nonce,
  });

  return fetchWithAuth<RevealByNonceResponse>(
    `/api/v1/reveal/by-nonce?${params}`,
    apiKey
  );
}

/**
 * 최근 N개 RAW 값 조회
 */
export async function fetchLatestRaw(
  sensor: string,
  limit: number = 20,
  apiKey: string
): Promise<RevealLatestResponse> {
  console.log(`[RevealAPI] Fetching latest ${limit} RAW values for sensor=${sensor}`);

  const params = new URLSearchParams({
    sensor,
    limit: limit.toString(),
  });

  return fetchWithAuth<RevealLatestResponse>(
    `/api/v1/reveal/latest?${params}`,
    apiKey
  );
}

/**
 * Reveal 저장소 통계 조회
 */
export async function fetchRevealStats(apiKey: string): Promise<RevealStatsResponse> {
  console.log('[RevealAPI] Fetching reveal stats');

  return fetchWithAuth<RevealStatsResponse>(
    '/api/v1/reveal/stats',
    apiKey
  );
}

/**
 * 모든 센서 목록 조회
 */
export async function fetchSensorList(apiKey: string): Promise<SensorListResponse> {
  console.log('[RevealAPI] Fetching sensor list');

  return fetchWithAuth<SensorListResponse>(
    '/api/v1/reveal/sensors',
    apiKey
  );
}

/**
 * API Key 검증
 */
export async function validateApiKey(apiKey: string): Promise<boolean> {
  try {
    await fetchRevealStats(apiKey);
    return true;
  } catch (error) {
    if (error instanceof RevealApiError && error.status === 403) {
      return false;
    }
    throw error;
  }
}
