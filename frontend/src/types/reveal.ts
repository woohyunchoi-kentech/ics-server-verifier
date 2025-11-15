/**
 * Reveal API 타입 정의
 */

export interface RevealItem {
  sensor: string;
  ts: string; // ISO 8601 format
  raw_value: number;
  scaled_value: number;
  commitment: string;
  nonce: string;
  verified: boolean;
}

export interface RevealLatestResponse {
  sensor: string;
  count: number;
  items: RevealItem[];
}

export interface RevealByNonceResponse {
  sensor: string;
  ts: string;
  raw_value: number;
  scaled_value: number;
  commitment: string;
  nonce: string;
  verified: boolean;
}

export interface RevealStatsResponse {
  total_stored: number;
  total_sensors: number;
  sensors: {
    [sensorId: string]: {
      count: number;
      max_capacity: number;
    };
  };
}

export interface SensorListResponse {
  sensors: string[];
  count: number;
}

export interface SensorRow {
  id: string;
  sensor: string;
  timestamp: string;
  ts: number; // Unix timestamp
  scaled_value: number;
  nonce: string;
  result: 'SUCCESS' | 'FAIL';
  verified: boolean;
}

export enum UserRole {
  ADMIN = 'admin',
  OPERATOR = 'operator',
  VIEWER = 'viewer',
}

export interface User {
  id: string;
  username: string;
  role: UserRole;
  token?: string;
}
