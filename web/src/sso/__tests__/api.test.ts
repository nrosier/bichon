import { afterEach, describe, expect, it } from 'vitest'
import axiosInstance from '@/api/axiosInstance'
import { backend_url } from '../api'

describe('backend_url', () => {
  const original = axiosInstance.defaults.baseURL

  afterEach(() => {
    axiosInstance.defaults.baseURL = original
  })

  it('stays root-relative when axios is based at "/"', () => {
    axiosInstance.defaults.baseURL = '/'
    expect(backend_url('/api/auth/oidc/login')).toBe('/api/auth/oidc/login')
  })

  it('keeps a deployed base path', () => {
    axiosInstance.defaults.baseURL = '/bichon'
    expect(backend_url('/api/auth/oidc/logout')).toBe(
      '/bichon/api/auth/oidc/logout'
    )
  })

  it('drops a trailing slash on the base path', () => {
    axiosInstance.defaults.baseURL = '/bichon/'
    expect(backend_url('/api/auth/oidc/login')).toBe(
      '/bichon/api/auth/oidc/login'
    )
  })

  it('works without a base', () => {
    axiosInstance.defaults.baseURL = undefined
    expect(backend_url('/api/auth/oidc/login')).toBe('/api/auth/oidc/login')
  })
})
