import axios from 'axios'
import type { FlowEntry, TopologyData, HeatmapPoint, AttackAlert, BannedIP } from '../types'

const API_BASE = '/api'

const apiClient = axios.create({
  baseURL: API_BASE,
  timeout: 5000,
})

export const fetchFlows = async (): Promise<FlowEntry[]> => {
  const response = await apiClient.get<FlowEntry[]>('/flows')
  return response.data
}

export const fetchTopology = async (): Promise<TopologyData> => {
  const response = await apiClient.get<TopologyData>('/topology')
  return response.data
}

export const fetchHeatmap = async (): Promise<HeatmapPoint[]> => {
  const response = await apiClient.get<HeatmapPoint[]>('/heatmap')
  return response.data
}

export const fetchAlerts = async (): Promise<AttackAlert[]> => {
  const response = await apiClient.get<AttackAlert[]>('/alerts')
  return response.data
}

export const fetchBannedIPs = async (): Promise<BannedIP[]> => {
  const response = await apiClient.get<BannedIP[]>('/banned')
  return response.data
}

export const unbanIP = async (ip: string): Promise<{ status: string; ip: string }> => {
  const response = await apiClient.post<{ status: string; ip: string }>('/unban', { ip })
  return response.data
}

export const checkHealth = async (): Promise<boolean> => {
  try {
    const response = await axios.get('/health', { timeout: 2000 })
    return response.status === 200
  } catch {
    return false
  }
}

export const formatBytes = (bytes: number): string => {
  if (bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
}

export const uint32ToIP = (ip: number): string => {
  return `${ip & 0xff}.${(ip >> 8) & 0xff}.${(ip >> 16) & 0xff}.${(ip >> 24) & 0xff}`
}
