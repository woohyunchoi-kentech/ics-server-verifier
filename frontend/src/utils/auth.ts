/**
 * 인증 및 권한 관리 유틸리티
 */

import { User, UserRole } from '../types/reveal';

/**
 * 로컬 스토리지에서 사용자 정보 가져오기
 */
export function getCurrentUser(): User | null {
  try {
    const userStr = localStorage.getItem('user');
    if (!userStr) return null;
    return JSON.parse(userStr) as User;
  } catch (error) {
    console.error('[Auth] Failed to parse user data:', error);
    return null;
  }
}

/**
 * API Key 가져오기
 */
export function getApiKey(): string | null {
  const user = getCurrentUser();
  return user?.token || localStorage.getItem('api_key');
}

/**
 * 사용자 저장
 */
export function setCurrentUser(user: User): void {
  localStorage.setItem('user', JSON.stringify(user));
  if (user.token) {
    localStorage.setItem('api_key', user.token);
  }
}

/**
 * 로그아웃
 */
export function logout(): void {
  localStorage.removeItem('user');
  localStorage.removeItem('api_key');
}

/**
 * RAW 값 조회 권한 확인
 */
export function canViewRawValues(user: User | null): boolean {
  if (!user) return false;
  return user.role === UserRole.ADMIN || user.role === UserRole.OPERATOR;
}

/**
 * 관리자 권한 확인
 */
export function isAdmin(user: User | null): boolean {
  if (!user) return false;
  return user.role === UserRole.ADMIN;
}
