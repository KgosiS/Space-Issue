import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { FormEvent, ReactNode, RefObject } from 'react'
import { bytesToHex } from '@noble/hashes/utils.js'
import { sha256 } from '@noble/hashes/sha2.js'
import {
  Archive, CheckCircle2, ChevronRight, CircleAlert, Cloud, Download, FileImage,
  FileVideo, HardDrive, Image as ImageIcon, LoaderCircle, LogOut, Menu, Plus,
  RefreshCw, Search, ShieldCheck, Upload, X,
} from 'lucide-react'
import './App.css'
import './StoragePage.css'

type ProviderInfo = { id: string; name: string; configured: boolean }
type Account = {
  id: string; provider: string; providerName: string; email: string; displayName?: string
  storageTotal: number | null; storageUsed: number | null; storageAvailable: number | null
  lastSyncedAt: number | null; status: string; figuresVerified: boolean
}
type Media = {
  id: string; filename: string; mimeType: string; size: number; checksum: string
  provider: string; accountId: string; accountEmail: string; providerFileId: string
  folder: string; uploadedAt: number; verificationStatus: string
  providerChecksum?: string | null; providerChecksumType?: string | null
}
const storageErrorMessages: Record<string, string> = {
  invalid_state: 'The storage connection expired or could not be validated. Please try again.',
  login_required: 'Sign in again before connecting a storage account.',
  cancelled: 'The storage provider connection was cancelled.',
  provider_failed: 'The storage provider connection could not be completed.',
}
type Job = {
  id: string; batchId: string; filename: string; mimeType: string; size: number
  checksum: string; status: string; bytesTransferred: number; error: string | null
  startedAt: number; completedAt: number | null; provider: string; accountEmail: string
  accountId: string; groupName: string; providerFileId: string | null; resumable?: boolean
}
type Bootstrap = {
  accounts: Account[]; media: Media[]; jobs: Job[]; providers: ProviderInfo[]
  defaultUploadAccountId?: string | null; providerManagementEnabled?: boolean
  directUploadsEnabled?: boolean; serverTime: number
}
type Page = 'Dashboard' | 'Library' | 'Storage locations' | 'Upload history' | 'Account & data'
type PendingFile = { clientId: string; file: File; checksum: string; included: boolean; accountId: string }
type PlannedJob = { clientId: string; filename: string; size: number; checksum: string; accepted: boolean; error?: string; account?: { id: string; provider: string; providerName: string; email: string } }
type AllocationGroup = { key: string; name: string; account: NonNullable<PlannedJob['account']>; files: PlannedJob[]; totalBytes: number }
type AuthMode = 'login' | 'register' | 'forgot' | 'reset' | 'recover' | 'verify'
type DirectUploadSession = {
  provider: string; sessionUrl?: string; uploadUrl?: string; expiresAt?: number
  fragmentSize?: number; chunkSize?: number; sessionId?: string | null
  sessionUrls?: { start: string; append: string; finish: string }
  accessToken?: string; bytesTransferred: number
}

function providerRequest(
  url: string,
  method: string,
  headers: Record<string, string>,
  body: Blob,
  activeXhr: { current: XMLHttpRequest | null },
  onProgress: (loaded: number) => void,
) {
  return new Promise<{ status: number; responseText: string; header: (name: string) => string }>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    activeXhr.current = xhr
    xhr.open(method, url)
    for (const [name, value] of Object.entries(headers)) xhr.setRequestHeader(name, value)
    xhr.upload.onprogress = event => {
      if (event.lengthComputable) onProgress(event.loaded)
    }
    const settle = () => {
      if (activeXhr.current === xhr) activeXhr.current = null
    }
    xhr.onload = () => {
      settle()
      resolve({
        status: xhr.status,
        responseText: xhr.responseText,
        header: name => xhr.getResponseHeader(name) ?? '',
      })
    }
    xhr.onerror = () => {
      settle()
      reject(new Error('Network or browser CORS error during direct provider upload. Re-select the original file to resume.'))
    }
    xhr.onabort = () => {
      settle()
      reject(new Error('Direct upload cancelled'))
    }
    xhr.send(body)
  })
}

const wait = (milliseconds: number) => new Promise(resolve => window.setTimeout(resolve, milliseconds))
const authErrorMessages: Record<string, string> = {
  google_state: 'Google sign-in expired or could not be validated. Please try again.',
  google_cancelled: 'Google sign-in was cancelled.',
  google_account_exists: 'That email already has a Nimbus account. Sign in with your password to continue.',
  account_unavailable: 'This account is unavailable. Contact support if you believe this is an error.',
  google_failed: 'Google sign-in could not be completed. Please try again.',
}

const formatBytes = (value: number | null | undefined) => {
  if (!Number.isFinite(value)) return 'Unavailable'
  const bytes = Number(value)
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = bytes / 1024
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++ }
  return `${size.toFixed(size >= 10 ? 1 : 2)} ${units[unit]}`
}

const dateTime = (time?: number | null) => time ? new Date(time).toLocaleString() : '—'
const extension = (filename: string) => filename.split('.').pop()?.toUpperCase() ?? 'FILE'
const fileKind = (mimeType: string) => mimeType.startsWith('video/') ? 'Video' : mimeType.startsWith('image/') ? 'Photo' : 'File'

async function sha256File(file: File, onProgress: (progress: number) => void) {
  const hash = sha256.create()
  const reader = file.stream().getReader()
  let read = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    hash.update(value)
    read += value.byteLength
    onProgress(file.size ? Math.round((read / file.size) * 100) : 100)
  }
  return bytesToHex(hash.digest())
}

async function request<T>(url: string, csrfToken = '', init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (csrfToken) headers.set('x-csrf-token', csrfToken)
  if (init.body && !(init.body instanceof FormData)) headers.set('content-type', 'application/json')
  const response = await fetch(url, { ...init, headers, credentials: 'same-origin' })
  if (!response.ok) {
    const data = await response.json().catch(() => ({}))
    throw new Error(data.error ?? `Request failed (${response.status})`)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

function ProviderIcon({ provider }: { provider: string }) {
  return <span className={`provider-icon ${provider.toLowerCase()}`}><Cloud size={17} /></span>
}

export default function App() {
  const [csrfToken, setCsrfToken] = useState('')
  const [authenticated, setAuthenticated] = useState(false)
  const [userEmail, setUserEmail] = useState('')
  const [health, setHealth] = useState<{ emailConfigured: boolean; googleAuthConfigured: boolean; encryptionConfigured: boolean; providers: ProviderInfo[] } | null>(null)
  const [authMode, setAuthMode] = useState<AuthMode>(() => {
    const params = new URLSearchParams(window.location.search)
    return params.has('verify_email') ? 'verify' : params.has('reset_password') ? 'reset' : 'login'
  })
  const [authNotice, setAuthNotice] = useState('')
  const [authToken, setAuthToken] = useState(() => new URLSearchParams(window.location.search).get('reset_password') ?? '')
  const [data, setData] = useState<Bootstrap | null>(null)
  const [page, setPage] = useState<Page>(() =>
    new URLSearchParams(window.location.search).has('storage_connected') ? 'Storage locations' : 'Dashboard',
  )
  const [error, setError] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const authError = params.get('auth_error')
    if (authError) return authErrorMessages[authError] ?? 'Sign-in could not be completed.'
    const storageError = params.get('storage_error')
    return storageError ? storageErrorMessages[storageError] ?? 'Storage connection could not be completed.' : ''
  })
  const [busy, setBusy] = useState(false)
  const [search, setSearch] = useState('')
  const [providerFilter, setProviderFilter] = useState('all')
  const [typeFilter, setTypeFilter] = useState('all')
  const [uploadOpen, setUploadOpen] = useState(false)
  const [pendingFiles, setPendingFiles] = useState<PendingFile[]>([])
  const [plan, setPlan] = useState<PlannedJob[]>([])
  const [uploadMode, setUploadMode] = useState<'select' | 'preview' | 'running'>('select')
  const [hashProgress, setHashProgress] = useState<{ name: string; progress: number } | null>(null)
  const [transferring, setTransferring] = useState<Record<string, number>>({})
  const [directTransfers, setDirectTransfers] = useState<Record<string, boolean>>({})
  const [canCancelDirect, setCanCancelDirect] = useState(false)
  const [selectedMedia, setSelectedMedia] = useState<Media | null>(null)
  const [syncing, setSyncing] = useState(false)
  const [providerAction, setProviderAction] = useState('')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [uploadRates, setUploadRates] = useState<Record<string, { bytesPerSecond: number; bytesTransferred: number; sampledAt: number }>>({})
  const [retryTarget, setRetryTarget] = useState<Job | null>(null)
  const [historyJobs, setHistoryJobs] = useState<Job[]>([])
  const [historyOffset, setHistoryOffset] = useState(0)
  const [historyHasMore, setHistoryHasMore] = useState(false)
  const [historyTotal, setHistoryTotal] = useState(0)
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [accountActionBusy, setAccountActionBusy] = useState(false)
  const picker = useRef<HTMLInputElement>(null)
  const retryPicker = useRef<HTMLInputElement>(null)
  const activeUploadXhr = useRef<XMLHttpRequest | null>(null)
  const activeUploadJobId = useRef('')
  const cancelledUploadJobs = useRef(new Set<string>())
  const authLinkProcessed = useRef(false)

  const loadData = useCallback(async () => {
    const fresh = await request<Bootstrap>('/api/bootstrap')
    setData(fresh)
    return fresh
  }, [])

  const loadSession = useCallback(async () => {
    try {
      const session = await request<{ csrfToken: string; user: { email: string } }>('/api/auth/session')
      setCsrfToken(session.csrfToken)
      setUserEmail(session.user.email)
      setAuthenticated(true)
      await loadData()
    } catch {
      setAuthenticated(false)
      setUserEmail('')
      setRecoveryCodes([])
      setData(null)
    }
  }, [loadData])

  useEffect(() => {
    void fetch('/api/health').then(response => response.json()).then(setHealth).catch(() => setHealth(null))
    queueMicrotask(() => { void loadSession() })
  }, [loadSession])

  useEffect(() => {
    if (authLinkProcessed.current) return
    authLinkProcessed.current = true
    const params = new URLSearchParams(window.location.search)
    const verificationToken = params.get('verify_email')
    if (verificationToken) {
      void request<{ message: string }>('/api/auth/verify-email', '', {
        method: 'POST', body: JSON.stringify({ token: verificationToken }),
      }).then(result => {
        setAuthMode('login')
        setAuthNotice(result.message)
      }).catch(cause => {
        setAuthMode('login')
        setError(cause instanceof Error ? cause.message : 'Email verification failed')
      }).finally(() => {
        params.delete('verify_email')
        window.history.replaceState({}, '', `${window.location.pathname}${params.toString() ? `?${params}` : ''}`)
      })
    } else if (params.has('reset_password')) {
      params.delete('reset_password')
    }
    if (params.has('auth_error')) params.delete('auth_error')
    if (params.has('storage_error')) params.delete('storage_error')
    if (params.has('storage_connected')) params.delete('storage_connected')
    if (!verificationToken) {
      window.history.replaceState({}, '', `${window.location.pathname}${params.toString() ? `?${params}` : ''}`)
    }
  }, [])

  useEffect(() => {
    if (!authenticated) return
    const events = new EventSource('/api/events')
    const reload = () => { void loadData().catch(cause => setError(cause.message)) }
    for (const event of ['state', 'batch']) events.addEventListener(event, reload)
    events.addEventListener('job', event => {
      const update = JSON.parse((event as MessageEvent).data) as Partial<Job> & { id: string }
      const now = Date.now()
      setUploadRates(current => {
        const previous = current[update.id]
        const bytes = update.bytesTransferred ?? 0
        const elapsed = previous ? (now - previous.sampledAt) / 1000 : 0
        return { ...current, [update.id]: { bytesPerSecond: elapsed > 0 && bytes > (previous?.bytesTransferred ?? 0) ? (bytes - (previous?.bytesTransferred ?? 0)) / elapsed : previous?.bytesPerSecond ?? 0, bytesTransferred: bytes, sampledAt: now } }
      })
      setData(current => current ? {
        ...current,
        jobs: current.jobs.map(job => job.id === update.id ? { ...job, ...update } : job),
      } : current)
    })
    const poll = window.setInterval(reload, 30_000)
    const quotaSync = window.setInterval(() => {
      void request('/api/accounts/sync', csrfToken, { method: 'POST' }).then(reload).catch(cause => setError(cause.message))
    }, 5 * 60_000)
    return () => { events.close(); window.clearInterval(poll); window.clearInterval(quotaSync) }
  }, [authenticated, csrfToken, loadData])

  const accounts = data?.accounts ?? []
  const providers = data?.providers ?? health?.providers ?? []
  const media = data?.media ?? EMPTY_MEDIA
  const jobs = data?.jobs ?? EMPTY_JOBS
  const connectedAccounts = accounts.filter(account => account.status === 'connected')
  const filteredMedia = useMemo(() => media.filter(item => {
    const matchSearch = `${item.filename} ${item.accountEmail} ${item.folder}`.toLowerCase().includes(search.toLowerCase())
    const matchProvider = providerFilter === 'all' || item.provider === providerFilter
    const kind = fileKind(item.mimeType).toLowerCase()
    const matchType = typeFilter === 'all' || kind === typeFilter
    return matchSearch && matchProvider && matchType
  }), [media, search, providerFilter, typeFilter])
  const totalUsed = connectedAccounts.filter(account => account.figuresVerified).reduce((sum, account) => sum + (account.storageUsed ?? 0), 0)
  const totalAvailable = connectedAccounts.filter(account => account.figuresVerified).reduce((sum, account) => sum + (account.storageAvailable ?? 0), 0)
  const completeStorageTotals = connectedAccounts.length > 0 && connectedAccounts.every(account =>
    account.figuresVerified && Number.isFinite(account.storageUsed) && Number.isFinite(account.storageAvailable),
  )
  const activeJobs = jobs.filter(job => ['Preparing', 'Uploading', 'Verifying', 'Retrying', 'Paused'].includes(job.status))
  const latestSync = Math.max(0, ...connectedAccounts.map(account => account.lastSyncedAt ?? 0))

  const submitAuth = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    setAuthNotice('')
    const values = new FormData(event.currentTarget)
    try {
      if (authMode === 'login') {
        const result = await request<{ csrfToken: string; user: { email: string } }>('/api/auth/login', '', {
          method: 'POST',
          body: JSON.stringify({ email: values.get('email'), password: values.get('password') }),
        })
        setCsrfToken(result.csrfToken)
        setUserEmail(result.user.email)
        setAuthenticated(true)
        await loadData()
      } else if (authMode === 'register') {
        const result = await request<{ message: string }>('/api/auth/register', '', {
          method: 'POST',
          body: JSON.stringify({
            fullName: values.get('fullName'), email: values.get('email'),
            password: values.get('password'), confirmPassword: values.get('confirmPassword'),
          }),
        })
        setAuthNotice(result.message)
        setAuthMode('login')
      } else if (authMode === 'forgot') {
        const result = await request<{ message: string }>('/api/auth/password/forgot', '', {
          method: 'POST', body: JSON.stringify({ email: values.get('email') }),
        })
        setAuthNotice(result.message)
        setAuthMode('login')
      } else if (authMode === 'reset') {
        const result = await request<{ message: string }>('/api/auth/password/reset', '', {
          method: 'POST',
          body: JSON.stringify({
            token: authToken, password: values.get('password'), confirmPassword: values.get('confirmPassword'),
          }),
        })
        setAuthNotice(result.message)
        setAuthToken('')
        setAuthMode('login')
      } else if (authMode === 'recover') {
        const result = await request<{ message: string }>('/api/auth/password/recover', '', {
          method: 'POST',
          body: JSON.stringify({
            code: values.get('recoveryCode'),
            password: values.get('password'),
            confirmPassword: values.get('confirmPassword'),
          }),
        })
        setAuthNotice(result.message)
        setAuthMode('login')
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Authentication request failed')
    } finally { setBusy(false) }
  }

  const logout = async () => {
    try { await request('/api/auth/logout', csrfToken, { method: 'POST' }) } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Logout failed')
    }
    setAuthenticated(false)
    setUserEmail('')
    setRecoveryCodes([])
    setData(null)
    setCsrfToken('')
  }

  const connectProvider = async (provider: string) => {
    setError('')
    try {
      const result = await request<{ authorizationUrl: string }>(`/api/oauth/${provider}/start`, csrfToken, { method: 'POST' })
      window.location.assign(result.authorizationUrl)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Could not start provider connection') }
  }

  const disconnectProvider = async (accountId: string) => {
    if (!window.confirm('Disconnect this storage account? Tlotlang credentials and related library/upload metadata will be deleted, but provider files and the provider authorization grant will remain. To revoke that grant, remove Tlotlang from the provider account security settings.')) return
    setProviderAction(accountId)
    setError('')
    try {
      await request(`/api/accounts/${encodeURIComponent(accountId)}`, csrfToken, { method: 'DELETE' })
      await loadData()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not disconnect storage account')
    } finally {
      setProviderAction('')
    }
  }

  const chooseDefaultDestination = async (accountId: string) => {
    setProviderAction('default')
    setError('')
    try {
      await request('/api/preferences/upload-destination', csrfToken, {
        method: 'PUT',
        body: JSON.stringify({ accountId: accountId || null }),
      })
      await loadData()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not update the default destination')
    } finally {
      setProviderAction('')
    }
  }

  const createRecoveryCodes = async () => {
    if (!window.confirm('Creating new recovery codes permanently invalidates any codes you previously saved. Continue?')) return
    setAccountActionBusy(true)
    setError('')
    try {
      const result = await request<{ codes: string[]; message: string }>('/api/auth/recovery-codes', csrfToken, { method: 'POST' })
      setRecoveryCodes(result.codes)
      setAuthNotice(result.message)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not create recovery codes')
    } finally {
      setAccountActionBusy(false)
    }
  }

  const deleteAccount = async () => {
    const confirmation = window.prompt(
      `This permanently deletes your Tlotlang account and its metadata. Files in connected Google, Microsoft or Dropbox accounts are not deleted. Type your sign-in email (${userEmail}) to continue.`,
    )
    if (confirmation === null) return
    setAccountActionBusy(true)
    setError('')
    try {
      await request('/api/account', csrfToken, {
        method: 'DELETE',
        body: JSON.stringify({ confirmEmail: confirmation }),
      })
      setAuthenticated(false)
      setData(null)
      setCsrfToken('')
      setUserEmail('')
      setRecoveryCodes([])
      setPage('Dashboard')
      setAuthNotice('Your Tlotlang account and metadata were deleted. Files in connected provider accounts were not deleted.')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not delete the account')
    } finally {
      setAccountActionBusy(false)
    }
  }

  const syncAccounts = async () => {
    setSyncing(true)
    setError('')
    try {
      await request('/api/accounts/sync', csrfToken, { method: 'POST' })
      await loadData()
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Storage synchronisation failed') }
    finally { setSyncing(false) }
  }

  const loadHistory = async (offset = 0) => {
    try {
      const result = await request<{ jobs: Job[]; offset: number; total: number; hasMore: boolean }>(`/api/history?offset=${offset}`)
      setHistoryJobs(current => offset ? [...current, ...result.jobs] : result.jobs)
      setHistoryOffset(offset + result.jobs.length)
      setHistoryHasMore(result.hasMore)
      setHistoryTotal(result.total)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Could not load upload history') }
  }

  const selectFiles = async (files: FileList | null) => {
    if (!files) return
    setError('')
    setUploadMode('select')
    setPlan([])
    const selected = Array.from(files)
    const entries: PendingFile[] = []
    try {
      for (const file of selected) {
        setHashProgress({ name: file.name, progress: 0 })
        const checksum = await sha256File(file, progress => setHashProgress({ name: file.name, progress }))
        entries.push({ clientId: crypto.randomUUID(), file, checksum, included: true, accountId: '' })
      }

      setPendingFiles(entries)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Could not fingerprint selected files') }
    finally { setHashProgress(null) }
  }

  const calculatePlan = async (files = pendingFiles) => {
    const included = files.filter(item => item.included)
    if (!included.length) { setError('Include at least one file in the upload'); return }
    setBusy(true)
    setError('')
    try {
      const result = await request<{ jobs: PlannedJob[] }>('/api/uploads/plan', csrfToken, {
        method: 'POST',
        body: JSON.stringify({ files: included.map(item => ({
          clientId: item.clientId, name: item.file.name, size: item.file.size,
          mimeType: item.file.type || 'application/octet-stream', checksum: item.checksum,
          ...(item.accountId ? { accountId: item.accountId } : {}),
        })) }),
      })
      setPlan(result.jobs)
      setUploadMode('preview')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Upload destinations could not be checked') }
    finally { setBusy(false) }
  }

  const retryFailedFile = async (file: FileList | null) => {
    const target = retryTarget
    const selectedFile = file?.[0]
    if (!target || !selectedFile) return
    setRetryTarget(null)
    if (selectedFile.name !== target.filename || selectedFile.size !== target.size) {
      setError(`Choose the original ${target.filename} (${formatBytes(target.size)}) to retry this upload.`)
      return
    }
    try {
      setHashProgress({ name: selectedFile.name, progress: 0 })
      const checksum = await sha256File(selectedFile, progress => setHashProgress({ name: selectedFile.name, progress }))
      if (checksum !== target.checksum) throw new Error('The selected file checksum does not match the failed upload.')
      if (data?.directUploadsEnabled && target.resumable) {
        setBusy(true)
        setUploadOpen(true)
        setUploadMode('running')
        await transferDirectJob(target, selectedFile)
        await loadData()
        return
      }
      const item: PendingFile = { clientId: crypto.randomUUID(), file: selectedFile, checksum, included: true, accountId: target.accountId }
      setPendingFiles([item])
      setUploadOpen(true)
      setUploadMode('select')
      await calculatePlan([item])
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not retry this file')
    } finally { setHashProgress(null); setBusy(false); setRetryTarget(null) }
  }

  const verifyFailedJob = async (job: Job) => {
    setError('')
    try {
      await request(`/api/uploads/${job.id}/verify`, csrfToken, { method: 'POST' })
      await loadData()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Provider verification failed')
    }
  }

  const groups = useMemo<AllocationGroup[]>(() => {
    const result = new Map<string, AllocationGroup>()
    for (const item of plan.filter(job => job.accepted && job.account)) {
      const account = item.account!
      const source = pendingFiles.find(file => file.clientId === item.clientId)
      const dateGroup = source ? new Date(source.file.lastModified).toISOString().slice(0, 10) : 'unknown-date'
      const sizeGroup = item.size < 10 * 1024 * 1024 ? 'small' : item.size < 100 * 1024 * 1024 ? 'standard' : 'large'
      const key = `${account.id}:${extension(item.filename)}:${dateGroup}:${sizeGroup}`
      const group = result.get(key) ?? {
        key, name: `${account.providerName} · ${extension(item.filename)} · ${dateGroup} · ${sizeGroup}`,
        account, files: [], totalBytes: 0,
      }
      group.files.push(item)
      group.totalBytes += item.size
      result.set(key, group)
    }
    return [...result.values()]
  }, [pendingFiles, plan])

  const updateDestination = async (group: AllocationGroup, accountId: string) => {
    const selectedIds = new Set(group.files.map(file => file.clientId))
    const next = pendingFiles.map(file => selectedIds.has(file.clientId) ? { ...file, accountId } : file)
    setPendingFiles(next)
    await calculatePlan(next)
  }

  const toggleFile = (clientId: string) => {
    setPendingFiles(current => current.map(item => item.clientId === clientId ? { ...item, included: !item.included } : item))
    setPlan([])
    setUploadMode('select')
  }

  const uploadOne = (job: { id: string; batchId: string; filename: string; size: number }, file: File) => new Promise<void>((resolve, reject) => {
    const form = new FormData()
    form.append('file', file, file.name)
    const xhr = new XMLHttpRequest()
    xhr.open('POST', `/api/uploads/${job.id}/file`)
    xhr.setRequestHeader('x-csrf-token', csrfToken)
    xhr.upload.onprogress = event => {
      if (event.lengthComputable) setTransferring(current => ({ ...current, [job.id]: Math.round(event.loaded / event.total * 100) }))
    }
    xhr.onload = () => {
      setTransferring(current => { const next = { ...current }; delete next[job.id]; return next })
      if (xhr.status >= 200 && xhr.status < 300) resolve()
      else {
        const result = JSON.parse(xhr.responseText || '{}')
        reject(new Error(result.error ?? `Upload failed (${xhr.status})`))
      }
    }
    xhr.onerror = () => reject(new Error('Network connection lost while sending file to Nimbus. Re-select the file to retry.'))
    xhr.send(form)
  })

  async function transferDirectJob(job: { id: string; filename: string; size: number }, file: File) {
    activeUploadJobId.current = job.id
    cancelledUploadJobs.current.delete(job.id)
    setCanCancelDirect(true)
    setDirectTransfers(current => ({ ...current, [job.id]: true }))
    const reportProgress = (bytes: number) => {
      setTransferring(current => ({ ...current, [job.id]: Math.min(100, Math.round(bytes / job.size * 100)) }))
    }
    const saveProgress = (bytes: number, sessionId?: string) => request(
      `/api/uploads/${encodeURIComponent(job.id)}/progress`,
      csrfToken,
      {
        method: 'POST',
        body: JSON.stringify({
          bytesTransferred: bytes,
          ...(sessionId ? { sessionId } : {}),
        }),
      },
    )
    const parseResponse = (responseText: string) => {
      try { return JSON.parse(responseText) as Record<string, unknown> }
      catch { return {} }
    }
    const xhrCall = (
      url: string,
      method: string,
      headers: Record<string, string>,
      body: Blob,
      baseOffset: number,
    ) => providerRequest(
      url,
      method,
      headers,
      body,
      activeUploadXhr,
      loaded => reportProgress(baseOffset + loaded),
    )

    try {
      const session = await request<DirectUploadSession>(
        `/api/uploads/${encodeURIComponent(job.id)}/session`,
        csrfToken,
        { method: 'POST' },
      )
      let providerFileId = ''

      if (session.provider === 'google' && session.sessionUrl) {
        const probe = async () => {
          const response = await xhrCall(session.sessionUrl!, 'PUT', {
            'content-range': `bytes */${file.size}`,
          }, new Blob(), 0)
          if (response.status === 200 || response.status === 201) {
            const result = parseResponse(response.responseText)
            if (typeof result.id === 'string') return { offset: file.size, fileId: result.id }
          }
          if (response.status !== 308) throw new Error(`Google Drive could not resume this upload (${response.status})`)
          const range = response.header('range').match(/bytes=0-(\d+)/i)
          return { offset: range ? Number(range[1]) + 1 : session.bytesTransferred, fileId: '' }
        }
        let state = await probe()
        let offset = Math.min(file.size, state.offset)
        providerFileId = state.fileId
        while (!providerFileId && offset < file.size) {
          const end = Math.min(offset + 8 * 1024 * 1024, file.size)
          let confirmed = false
          for (let attempt = 0; attempt < 4 && !confirmed; attempt++) {
            try {
              const response = await xhrCall(session.sessionUrl, 'PUT', {
                'content-type': file.type || 'application/octet-stream',
                'content-range': `bytes ${offset}-${end - 1}/${file.size}`,
              }, file.slice(offset, end), offset)
              if (response.status === 308) {
                const range = response.header('range').match(/bytes=0-(\d+)/i)
                offset = range ? Number(range[1]) + 1 : end
                await saveProgress(offset)
                confirmed = true
              } else if (response.status === 200 || response.status === 201) {
                const result = parseResponse(response.responseText)
                providerFileId = typeof result.id === 'string' ? result.id : ''
                if (!providerFileId) throw new Error('Google Drive did not return a file ID')
                offset = end
                await saveProgress(offset)
                confirmed = true
              } else if (response.status === 429 || response.status >= 500) {
                throw new Error(`Temporary Google Drive upload error (${response.status})`)
              } else {
                throw new Error(`Google Drive upload failed (${response.status})`)
              }
            } catch (cause) {
              if (cancelledUploadJobs.current.has(job.id)) throw cause
              if (attempt === 3) throw cause
              await wait(500 * (2 ** attempt))
              state = await probe()
              offset = Math.min(file.size, state.offset)
              providerFileId = state.fileId
              confirmed = Boolean(providerFileId) || offset >= end
            }
          }
        }
      } else if (session.provider === 'onedrive' && session.uploadUrl) {
        const probe = async () => {
          const response = await xhrCall(session.uploadUrl!, 'GET', {}, new Blob(), 0)
          if (response.status !== 200) throw new Error(`OneDrive upload session is unavailable (${response.status})`)
          const result = parseResponse(response.responseText)
          const ranges = result.nextExpectedRanges
          if (Array.isArray(ranges) && typeof ranges[0] === 'string') {
            return Number.parseInt(ranges[0], 10) || 0
          }
          return file.size
        }
        let offset = await probe()
        while (offset < file.size) {
          const chunkSize = session.fragmentSize ?? 10 * 1024 * 1024
          const end = Math.min(offset + chunkSize, file.size)
          let confirmed = false
          for (let attempt = 0; attempt < 4 && !confirmed; attempt++) {
            try {
              const response = await xhrCall(session.uploadUrl, 'PUT', {
                'content-range': `bytes ${offset}-${end - 1}/${file.size}`,
              }, file.slice(offset, end), offset)
              if (response.status === 202) {
                const result = parseResponse(response.responseText)
                const ranges = result.nextExpectedRanges
                offset = Array.isArray(ranges) && typeof ranges[0] === 'string'
                  ? Number.parseInt(ranges[0], 10) || end
                  : end
                await saveProgress(offset)
                confirmed = true
              } else if (response.status === 200 || response.status === 201) {
                const result = parseResponse(response.responseText)
                providerFileId = typeof result.id === 'string' ? result.id : ''
                if (!providerFileId) throw new Error('OneDrive did not return a file ID')
                offset = end
                await saveProgress(offset)
                confirmed = true
              } else if (response.status === 429 || response.status >= 500) {
                throw new Error(`Temporary OneDrive upload error (${response.status})`)
              } else {
                throw new Error(`OneDrive upload failed (${response.status})`)
              }
            } catch (cause) {
              if (cancelledUploadJobs.current.has(job.id)) throw cause
              if (attempt === 3) throw cause
              await wait(500 * (2 ** attempt))
              offset = await probe()
              confirmed = offset >= end
            }
          }
        }
        if (!providerFileId && offset === file.size) {
          const response = await xhrCall(session.uploadUrl, 'GET', {}, new Blob(), 0)
          const result = parseResponse(response.responseText)
          if (typeof result.id === 'string') providerFileId = result.id
        }
      } else if (session.provider === 'dropbox' && session.sessionUrls && session.accessToken) {
        const authorization = { authorization: `Bearer ${session.accessToken}` }
        const dropboxHeaders = (argument: Record<string, unknown>) => ({
          ...authorization,
          'content-type': 'application/octet-stream',
          'dropbox-api-arg': JSON.stringify(argument),
        })
        const retryDropboxRequest = async (
          url: string,
          headers: Record<string, string>,
          body: Blob,
          baseOffset: number,
        ) => {
          for (let attempt = 0; attempt < 4; attempt++) {
            try {
              const response = await xhrCall(url, 'POST', headers, body, baseOffset)
              if (response.status !== 429 && response.status < 500) return response
              if (attempt === 3) return response
            } catch (cause) {
              if (cancelledUploadJobs.current.has(job.id) || attempt === 3) throw cause
            }
            await wait(500 * (2 ** attempt))
          }
          throw new Error('Dropbox upload failed after retries')
        }
        let sessionId = session.sessionId ?? ''
        let offset = Math.min(file.size, session.bytesTransferred)
        if (!sessionId) {
          const firstEnd = Math.min(file.size, session.chunkSize ?? 8 * 1024 * 1024)
          const response = await retryDropboxRequest(
            session.sessionUrls.start,
            dropboxHeaders({ close: false }),
            file.slice(0, firstEnd),
            0,
          )
          if (response.status !== 200) throw new Error(`Dropbox upload session failed (${response.status})`)
          const result = parseResponse(response.responseText)
          sessionId = typeof result.session_id === 'string' ? result.session_id : ''
          if (!sessionId) throw new Error('Dropbox did not return an upload session')
          offset = firstEnd
          await saveProgress(offset, sessionId)
          reportProgress(offset)
        }
        while (offset < file.size) {
          const end = Math.min(offset + (session.chunkSize ?? 8 * 1024 * 1024), file.size)
          const isLast = end === file.size
          const endpoint = isLast ? session.sessionUrls.finish : session.sessionUrls.append
          const argument = isLast
            ? {
              cursor: { session_id: sessionId, offset },
              commit: { path: `/${job.filename}`, mode: 'add', autorename: true, mute: true, strict_conflict: false },
            }
            : { cursor: { session_id: sessionId, offset }, close: false }
          const response = await retryDropboxRequest(
            endpoint,
            dropboxHeaders(argument),
            file.slice(offset, end),
            offset,
          )
          if (response.status === 409) {
            const result = parseResponse(response.responseText)
            const correct = (result.error as { incorrect_offset?: { correct_offset?: number } } | undefined)
              ?.incorrect_offset?.correct_offset
            if (!Number.isSafeInteger(correct) || Number(correct) < 0 || Number(correct) > file.size) {
              throw new Error('Dropbox upload offset could not be recovered. Retry this upload.')
            }
            offset = Number(correct)
            continue
          }
          if (response.status !== 200) throw new Error(`Dropbox upload failed (${response.status})`)
          offset = end
          if (isLast) {
            const result = parseResponse(response.responseText)
            providerFileId = typeof result.id === 'string' ? result.id : ''
            if (!providerFileId) throw new Error('Dropbox did not return a completed file ID')
          } else {
            await saveProgress(offset, sessionId)
          }
        }
        if (!providerFileId && offset === file.size) {
          const response = await retryDropboxRequest(
            session.sessionUrls.finish,
            dropboxHeaders({
              cursor: { session_id: sessionId, offset },
              commit: { path: `/${job.filename}`, mode: 'add', autorename: true, mute: true, strict_conflict: false },
            }),
            new Blob(),
            offset,
          )
          if (response.status !== 200) throw new Error(`Dropbox upload could not be finalized (${response.status})`)
          const result = parseResponse(response.responseText)
          providerFileId = typeof result.id === 'string' ? result.id : ''
        }
      } else {
        throw new Error('The provider did not return a valid direct-upload session')
      }

      if (!providerFileId) throw new Error('The provider did not confirm upload completion')
      reportProgress(file.size)
      await request(`/api/uploads/${encodeURIComponent(job.id)}/complete`, csrfToken, {
        method: 'POST',
        body: JSON.stringify({ providerFileId }),
      })
    } catch (cause) {
      if (!cancelledUploadJobs.current.has(job.id)) {
        await request(`/api/uploads/${encodeURIComponent(job.id)}/failed`, csrfToken, { method: 'POST' }).catch(() => undefined)
      }
      throw cause
    } finally {
      activeUploadXhr.current = null
      activeUploadJobId.current = ''
      setCanCancelDirect(false)
      setDirectTransfers(current => { const next = { ...current }; delete next[job.id]; return next })
      setTransferring(current => { const next = { ...current }; delete next[job.id]; return next })
    }
  }

  const cancelCurrentDirectUpload = async () => {
    const jobId = activeUploadJobId.current
    if (!jobId) return
    cancelledUploadJobs.current.add(jobId)
    activeUploadXhr.current?.abort()
    try {
      const result = await request<{ remoteSessionMayExpire: boolean }>(
        `/api/uploads/${encodeURIComponent(jobId)}/cancel`,
        csrfToken,
        { method: 'POST' },
      )
      if (result.remoteSessionMayExpire) {
        setError('Transfer cancelled. A provider-side session may remain until that provider expires it.')
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not cancel this upload')
    }
  }

  const startUploads = async (groupNames: Record<string, string>) => {
    const accepted = plan.filter(item => item.accepted && item.account)
    if (!accepted.length) return
    setBusy(true)
    setError('')
    try {
      const started = await request<{ batchId: string; jobs: Array<{ id: string; batchId: string; filename: string; size: number; checksum: string; account: { id: string } }> }>('/api/uploads/batches', csrfToken, {
        method: 'POST',
        body: JSON.stringify({ files: accepted.map(item => ({
          name: item.filename, size: item.size, mimeType: pendingFiles.find(file => file.clientId === item.clientId)?.file.type || 'application/octet-stream',
          checksum: item.checksum, accountId: item.account!.id,
          groupName: groupNames[`${item.account!.id}:${extension(item.filename)}:${new Date(pendingFiles.find(file => file.clientId === item.clientId)?.file.lastModified ?? 0).toISOString().slice(0, 10)}:${item.size < 10 * 1024 * 1024 ? 'small' : item.size < 100 * 1024 * 1024 ? 'standard' : 'large'}`] ?? `${item.account!.providerName} · ${extension(item.filename)} group`,
        })) }),
      })
      setUploadMode('running')
      const failed: string[] = []
      for (const job of started.jobs) {
        const source = pendingFiles.find(item => item.checksum === job.checksum)
        if (!source) { failed.push(job.filename); continue }
        try {
          if (data?.directUploadsEnabled) await transferDirectJob(job, source.file)
          else await uploadOne(job, source.file)
        } catch (cause) {
          if (cancelledUploadJobs.current.has(job.id)) break
          failed.push(`${job.filename}: ${cause instanceof Error ? cause.message : 'Upload failed'}`)
        }
        await loadData().catch(() => {})
      }
      await loadData()
      if (failed.length) setError(`Some files failed: ${failed.join('; ')}`)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Could not start upload batch') }
    finally { setBusy(false) }
  }

  const download = async (item: Media) => {
    if (data?.directUploadsEnabled) {
      try {
        const result = await request<{ url: string }>(`/api/media/${encodeURIComponent(item.id)}/link`)
        const link = document.createElement('a')
        link.href = result.url
        link.target = '_blank'
        link.rel = 'noopener noreferrer'
        link.setAttribute('aria-label', `Open provider download for ${item.filename}`)
        document.body.append(link)
        link.click()
        link.remove()
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : 'Could not create a provider download link')
      }
      return
    }
    const link = document.createElement('a')
    link.href = `/api/media/${encodeURIComponent(item.id)}/download`
    link.download = item.filename
    document.body.append(link)
    link.click()
    link.remove()
  }

  const removeMedia = async (item: Media, deleteFromProvider: boolean) => {
    const confirmation = deleteFromProvider
      ? `Permanently delete ${item.filename} from ${item.provider} and remove its Tlotlang metadata? This cannot be undone.`
      : `Remove ${item.filename} from the Tlotlang library only? The file will remain in ${item.provider}.`
    if (!window.confirm(confirmation)) return
    try {
      await request(`/api/media/${encodeURIComponent(item.id)}`, csrfToken, {
        method: 'DELETE',
        body: JSON.stringify({ deleteFromProvider }),
      })
      setSelectedMedia(null)
      await loadData()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not remove this media record')
    }
  }

  if (!authenticated) {
    return <LoginPage
      mode={authMode} onModeChange={mode => { setAuthMode(mode); setError(''); setAuthNotice('') }}
      onSubmit={submitAuth} busy={busy} error={error} notice={authNotice} health={health}
    />
  }

  return (
    <div className="app-shell">
      {mobileNavOpen && <button className="nav-backdrop" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}
      <aside className={`sidebar ${mobileNavOpen ? 'open' : ''}`}>
        <div className="brand"><div className="brand-mark"><Cloud size={19} /></div><span>Nimbus</span></div>
        <nav>
          {(['Dashboard', 'Library', 'Storage locations', 'Upload history', 'Account & data'] as const).map(item => (
            <button key={item} className={page === item ? 'active' : ''} onClick={() => {
              setPage(item)
              setMobileNavOpen(false)
              if (item === 'Upload history') void loadHistory(0)
            }}>
              {item === 'Dashboard' ? <HardDrive size={17} /> : item === 'Library' ? <ImageIcon size={17} /> : item === 'Upload history' ? <Archive size={17} /> : item === 'Account & data' ? <ShieldCheck size={17} /> : <Cloud size={17} />}
              {item}
            </button>
          ))}
        </nav>
        <div className="sidebar-note">
          <ShieldCheck size={17} />
          <strong>Private by design</strong>
          <span>Your storage credentials are encrypted on this server.</span>
        </div>
        <button className="logout" onClick={logout}><LogOut size={16} /> Sign out</button>
      </aside>

      <main className="main">
        <input ref={retryPicker} hidden type="file" accept="image/heic,image/heif,image/jpeg,image/png,video/quicktime,video/mp4,.heic,.heif,.jpg,.jpeg,.png,.mov,.mp4" onChange={event => { void retryFailedFile(event.target.files); event.currentTarget.value = '' }} />
        <header className="topbar">
          <button className="mobile-menu" aria-label="Open menu" onClick={() => setMobileNavOpen(true)}><Menu size={19} /></button>
          <div><h1>{page}</h1><p>Private photo and video library</p></div>
          <div className="top-actions">
            <span className="live-indicator"><i /> Live updates enabled</span>
            <button className="secondary-button" onClick={syncAccounts} disabled={syncing || !connectedAccounts.length}>
              {syncing ? <LoaderCircle className="spin" size={15} /> : <RefreshCw size={15} />} Sync storage
            </button>
            <button className="primary-button" onClick={() => { setUploadOpen(true); setUploadMode('select'); setPendingFiles([]); setPlan([]) }}><Upload size={16} /> Upload</button>
          </div>
        </header>

        <div className="content">
          {error && <div className="alert"><CircleAlert size={16} /> <span>{error}</span><button aria-label="Dismiss" onClick={() => setError('')}><X size={15} /></button></div>}

          {page === 'Dashboard' && <>
            <div className="metrics">
              <Metric icon={<HardDrive size={19} />} label="Used storage" value={completeStorageTotals ? formatBytes(totalUsed) : 'Unavailable'} note={completeStorageTotals ? 'Verified provider usage' : 'Sync all connected accounts'} />
              <Metric icon={<Cloud size={19} />} label="Available" value={completeStorageTotals ? formatBytes(totalAvailable) : 'Unavailable'} note={completeStorageTotals ? 'Across synced accounts' : 'Quota is not fully available'} />
              <Metric icon={<ImageIcon size={19} />} label="Photos" value={String(media.filter(file => fileKind(file.mimeType) === 'Photo').length)} note="Verified files in library" />
              <Metric icon={<FileVideo size={19} />} label="Videos" value={String(media.filter(file => fileKind(file.mimeType) === 'Video').length)} note="Verified files in library" />
              <Metric icon={<Archive size={19} />} label="Verified files" value={String(media.length)} note="Indexed originals" />
            </div>
            <div className="dashboard-grid">
              <section className="panel recent-panel">
                <div className="panel-heading"><div><h2>Recent uploads</h2><p>Only files verified in a connected provider appear here.</p></div><button className="text-button" onClick={() => setPage('Library')}>Browse library <ChevronRight size={14} /></button></div>
                <MediaTable media={media.slice(0, 8)} onSelect={setSelectedMedia} onDownload={download} />
                {!media.length && <EmptyState title="No verified files yet" description="Connect a storage account, then upload an original file. Unverified or demo data is never shown." />}
              </section>
              <section className="panel accounts-panel">
                <div className="panel-heading"><div><h2>Connected accounts</h2><p>Storage details from provider APIs</p></div></div>
                {connectedAccounts.length ? connectedAccounts.map(account => <AccountRow key={account.id} account={account} />) : <EmptyState title="No accounts connected" description="Connect a provider to see real quota and upload files." />}
                <div className="sync-label">Last successful sync: {dateTime(latestSync)}</div>
              </section>
            </div>
            <section className="panel activity-panel">
              <div className="panel-heading"><div><h2>Live upload activity</h2><p>Progress and status are reported by the upload server.</p></div><span className="activity-count">{activeJobs.length} active</span></div>
              <BulkGroups jobs={jobs} />
              <JobsTable jobs={jobs.slice(0, 8)} transferring={transferring} directTransfers={directTransfers} uploadRates={uploadRates} onRetry={job => { setRetryTarget(job); retryPicker.current?.click() }} onVerify={verifyFailedJob} />
              {!jobs.length && <EmptyState title="No upload activity" description="Persistent upload jobs will appear here when an upload begins." />}
            </section>
          </>}

          {page === 'Library' && <>
            <div className="library-toolbar">
              <label className="search-field"><Search size={16} /><input value={search} onChange={event => setSearch(event.target.value)} placeholder="Search filename, account, folder" /></label>
              <select value={providerFilter} onChange={event => setProviderFilter(event.target.value)}><option value="all">All providers</option>{providers.map(provider => <option value={provider.id} key={provider.id}>{provider.name}</option>)}</select>
              <select value={typeFilter} onChange={event => setTypeFilter(event.target.value)}><option value="all">All file types</option><option value="photo">Photos</option><option value="video">Videos</option></select>
              <span>{filteredMedia.length} verified files</span>
            </div>
            <section className="panel"><MediaTable media={filteredMedia} onSelect={setSelectedMedia} onDownload={download} />{!filteredMedia.length && <EmptyState title="No matching files" description={media.length ? 'Try different search terms or filters.' : 'Verified files from connected accounts will appear here.'} />}</section>
          </>}

          {page === 'Upload history' && <section className="panel activity-panel">
            <div className="panel-heading"><div><h2>Upload history</h2><p>{historyTotal} persistent upload jobs · file-level status and destination</p></div><button className="secondary-button" onClick={() => loadHistory(0)}><RefreshCw size={14} /> Refresh history</button></div>
            <BulkGroups jobs={historyJobs} />
            <JobsTable jobs={historyJobs} transferring={transferring} directTransfers={directTransfers} uploadRates={uploadRates} onRetry={job => { setRetryTarget(job); retryPicker.current?.click() }} onVerify={verifyFailedJob} />
            {!historyJobs.length && <EmptyState title="No uploads yet" description="Upload jobs remain available here after you leave the dashboard." />}
            {historyHasMore && <div className="history-more"><button className="secondary-button" onClick={() => loadHistory(historyOffset)}>Load older uploads</button></div>}
          </section>}

          {page === 'Storage locations' && <StoragePage
            providers={providers} accounts={accounts} media={media}
            defaultUploadAccountId={data?.defaultUploadAccountId ?? null}
            managementEnabled={data?.providerManagementEnabled === true}
            providerAction={providerAction} onConnect={connectProvider}
            onDisconnect={disconnectProvider} onDefaultChange={chooseDefaultDestination}
          />}

          {page === 'Account & data' && <>
            <section className="panel account-settings-panel">
              <div className="panel-heading"><div><h2>Account access</h2><p>{userEmail}</p></div></div>
              <p>Email delivery is not configured. Email verification and email-based password reset are unavailable. Google sign-in is available when configured; recovery codes can restore password access if you saved them in advance.</p>
              <button className="secondary-button" onClick={createRecoveryCodes} disabled={accountActionBusy}>
                {accountActionBusy ? <LoaderCircle className="spin" size={15} /> : <ShieldCheck size={15} />} Generate one-time recovery codes
              </button>
              {recoveryCodes.length > 0 && <div className="recovery-codes">
                <strong>Save these codes now. They will not be shown again.</strong>
                <pre>{recoveryCodes.join('\n')}</pre>
                <button className="text-button" onClick={() => setRecoveryCodes([])}>Hide codes</button>
              </div>}
            </section>
            <section className="panel account-settings-panel">
              <div className="panel-heading"><div><h2>Your data</h2><p>Export metadata or permanently delete this Tlotlang account.</p></div></div>
              <p>The export contains your profile, storage-account details and library/upload metadata. It excludes passwords, session identifiers, encrypted provider credentials and temporary upload-session URLs. Media files are not included.</p>
              <a className="secondary-button" href="/api/account/export"><Download size={15} /> Download account-data export</a>
            </section>
            <section className="panel account-delete-panel">
              <div className="panel-heading"><div><h2>Delete account</h2><p>This action permanently removes Tlotlang-held account data.</p></div></div>
              <p>Provider files and provider authorization grants are not revoked. Remove Tlotlang from each provider's security settings to revoke those grants. Deletion also cannot remove copies retained in a database backup. You must have signed in within the last 10 minutes.</p>
              <button className="danger-button" onClick={deleteAccount} disabled={accountActionBusy}>
                <X size={15} /> Permanently delete account and metadata
              </button>
            </section>
          </>}
        </div>
      </main>

      {selectedMedia && <MediaDetails
        item={selectedMedia}
        directUploadsEnabled={data?.directUploadsEnabled === true}
        onClose={() => setSelectedMedia(null)}
        onDownload={() => { void download(selectedMedia) }}
        onDelete={removeMedia}
      />}
      {uploadOpen && <UploadDialog
        accounts={connectedAccounts} pendingFiles={pendingFiles}
        plan={plan} groups={groups} mode={uploadMode} busy={busy} hashProgress={hashProgress}
        picker={picker} onPick={selectFiles} onCalculate={calculatePlan} onStart={startUploads}
        onCancel={cancelCurrentDirectUpload} canCancelDirect={canCancelDirect}
        onClose={() => { if (!busy) { setUploadOpen(false); setError('') } }}
        onToggleFile={toggleFile} onDestination={updateDestination}
      />}
    </div>
  )
}

const EMPTY_MEDIA: Media[] = []
const EMPTY_JOBS: Job[] = []

function LoginPage({ mode, onModeChange, onSubmit, busy, error, notice, health }: {
  mode: AuthMode
  onModeChange: (mode: AuthMode) => void
  onSubmit: (event: FormEvent<HTMLFormElement>) => void
  busy: boolean
  error: string
  notice: string
  health: { emailConfigured: boolean; googleAuthConfigured: boolean; encryptionConfigured: boolean; providers: ProviderInfo[] } | null
}) {
  const heading = mode === 'register' ? 'Create your private library account'
    : mode === 'forgot' ? 'Reset your password'
      : mode === 'reset' ? 'Choose a new password'
        : mode === 'recover' ? 'Use a recovery code'
        : mode === 'verify' ? 'Verifying your email'
          : 'Sign in to your private library'
  const description = mode === 'register' ? 'Create an account to securely store your library.'
    : mode === 'forgot' ? 'We’ll email a reset link if an eligible account exists.'
      : mode === 'reset' ? 'Choose a new password of at least 12 characters.'
      : mode === 'recover' ? 'A recovery code works once. This will sign out all active sessions.'
        : mode === 'verify' ? 'Please wait while we validate your verification link.'
          : 'Your files and storage connections are private to your account.'
  return <div className="login-page">
    <div className="login-card">
      <div className="brand login-brand"><div className="brand-mark"><Cloud size={20} /></div><span>Nimbus</span></div>
      <h1>{heading}</h1>
      <p>{description}</p>
      {!health && <div className="setup-notice"><CircleAlert size={17} /><span>The application server is unreachable. Start the API server before signing in.</span></div>}
      {health && !health.emailConfigured && ['register', 'forgot'].includes(mode) && <div className="setup-notice"><CircleAlert size={17} /><span>Email delivery is unavailable. Email-based registration and password reset are disabled. Use Google sign-in or a recovery code saved in advance.</span></div>}
      {error && <div className="alert"><CircleAlert size={16} />{error}</div>}
      {notice && <div className="auth-notice"><CheckCircle2 size={15} />{notice}</div>}
      {mode === 'verify' ? <div className="auth-progress"><LoaderCircle className="spin" size={18} /> Checking your verification link…</div> : <form onSubmit={onSubmit}>
        {mode === 'register' && <>
          <label htmlFor="full-name">Full name</label>
          <input id="full-name" name="fullName" type="text" autoComplete="name" maxLength={100} required />
        </>}
        {['login', 'register', 'forgot'].includes(mode) && <>
          <label htmlFor="email">Email address</label>
          <input id="email" name="email" type="email" autoComplete="email" maxLength={254} required />
        </>}
        {mode === 'recover' && <>
          <label htmlFor="recovery-code">Recovery code</label>
          <input id="recovery-code" name="recoveryCode" type="text" autoComplete="off" maxLength={64} required />
        </>}
        {['login', 'register', 'reset', 'recover'].includes(mode) && <>
          <label htmlFor="password">{mode === 'login' ? 'Password' : 'Password (12+ characters)'}</label>
          <input id="password" name="password" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={mode === 'login' ? undefined : 12} required />
        </>}
        {['register', 'reset', 'recover'].includes(mode) && <>
          <label htmlFor="confirm-password">Confirm password</label>
          <input id="confirm-password" name="confirmPassword" type="password" autoComplete="new-password" minLength={12} required />
        </>}
        <button className="primary-button" disabled={busy || (mode === 'register' && !health?.emailConfigured)}>
          {busy ? <LoaderCircle className="spin" size={15} /> : null}
          {busy ? 'Please wait…' : mode === 'register' ? 'Create account' : mode === 'forgot' ? 'Send reset link' : ['reset', 'recover'].includes(mode) ? 'Update password' : 'Sign in securely'}
        </button>
      </form>}
      {health?.googleAuthConfigured && ['login', 'register'].includes(mode) && <a className="google-button" href="/api/auth/google/start">Continue with Google</a>}
      {mode === 'login' && <div className="auth-links"><button onClick={() => onModeChange('forgot')}>Forgot password?</button><button onClick={() => onModeChange('recover')}>Use a recovery code</button><button onClick={() => onModeChange('register')}>Create an account</button></div>}
      {mode !== 'login' && mode !== 'verify' && <div className="auth-links"><button onClick={() => onModeChange('login')}>Back to sign in</button></div>}
      <small><ShieldCheck size={14} /> Private session · HTTP-only cookie · 12-hour expiry</small>
    </div>
  </div>
}

function Metric({ icon, label, value, note }: { icon: ReactNode; label: string; value: string; note: string }) {
  return <article className="metric"><div className="metric-icon">{icon}</div><div><span>{label}</span><strong>{value}</strong><small>{note}</small></div></article>
}

function EmptyState({ title, description }: { title: string; description: string }) {
  return <div className="empty-state"><div><Archive size={19} /></div><strong>{title}</strong><span>{description}</span></div>
}

function AccountRow({ account }: { account: Account }) {
  return <article className="account-row">
    <ProviderIcon provider={account.provider} />
    <div className="account-name"><strong>{account.providerName}</strong><span>{account.email}</span></div>
    <div className="account-usage"><strong>{formatBytes(account.storageUsed)}</strong><span>{account.figuresVerified ? `used · ${formatBytes(account.storageAvailable)} free` : account.lastSyncedAt ? 'Last synced values · stale' : 'Quota unavailable'}</span></div>
    <span className={`verified-tag ${account.figuresVerified ? '' : 'stale'}`}><CheckCircle2 size={13} />{account.figuresVerified ? 'Verified' : 'Sync needed'}</span>
  </article>
}

function MediaTable({ media, onSelect, onDownload }: { media: Media[]; onSelect: (item: Media) => void; onDownload: (item: Media) => void }) {
  if (!media.length) return null
  return <div className="table-scroll"><table><thead><tr><th>Original file</th><th>Exact storage location</th><th>Uploaded</th><th>Size</th><th>Verification</th><th></th></tr></thead><tbody>
    {media.map(item => <tr key={item.id}>
      <td><button className="filename-button" onClick={() => onSelect(item)}><span className="file-icon">{fileKind(item.mimeType) === 'Video' ? <FileVideo size={17} /> : <FileImage size={17} />}</span><span><strong>{item.filename}</strong><small>{item.mimeType || 'Unknown format'}</small></span></button></td>
      <td><span className="location-cell"><ProviderIcon provider={item.provider} /><span><strong>{item.provider}</strong><small>{item.accountEmail} · {item.folder}</small></span></span></td>
      <td>{dateTime(item.uploadedAt)}</td><td>{formatBytes(item.size)}</td>
      <td><span className="verified-tag"><CheckCircle2 size={13} />Verified</span></td>
      <td><button className="icon-button" aria-label={`Download ${item.filename}`} onClick={() => onDownload(item)}><Download size={16} /></button></td>
    </tr>)}
  </tbody></table></div>
}

function BulkGroups({ jobs }: { jobs: Job[] }) {
  const groups = new Map<string, Job[]>()
  for (const job of jobs) {
    const key = `${job.batchId}:${job.accountId}:${job.groupName || 'Uploads'}`
    groups.set(key, [...(groups.get(key) ?? []), job])
  }
  if (!groups.size) return null
  return <div className="bulk-groups">{[...groups.values()].map(group => {
    const completed = group.filter(job => job.status === 'Completed').length
    const failed = group.filter(job => job.status === 'Failed').length
    const transferred = group.reduce((sum, job) => sum + job.bytesTransferred, 0)
    const total = group.reduce((sum, job) => sum + job.size, 0)
    const progress = total ? Math.round(transferred / total * 100) : 0
    const status = failed ? 'Failed files' : completed === group.length ? 'Verified' : 'In progress'
    return <article className="bulk-group" key={`${group[0].batchId}:${group[0].accountId}:${group[0].groupName}`}>
      <div><strong>{group[0].groupName || 'Uploads'}</strong><span>{group[0].provider} · {group[0].accountEmail}</span></div>
      <span>{completed}/{group.length} completed{failed ? ` · ${failed} failed` : ''}</span>
      <span>{formatBytes(transferred)} / {formatBytes(total)}</span>
      <span className={failed ? 'failed-text' : ''}>{status}</span>
      <div className="progress-track"><span style={{ width: `${progress}%` }} /></div>
    </article>
  })}</div>
}

function JobsTable({ jobs, transferring, directTransfers, uploadRates, onRetry, onVerify }: { jobs: Job[]; transferring: Record<string, number>; directTransfers: Record<string, boolean>; uploadRates: Record<string, { bytesPerSecond: number; sampledAt: number }>; onRetry: (job: Job) => void; onVerify: (job: Job) => void }) {
  if (!jobs.length) return null
  return <div className="table-scroll"><table><thead><tr><th>File</th><th>Destination account</th><th>Status</th><th>Progress</th><th>Started / completed</th><th>Recovery</th></tr></thead><tbody>
    {jobs.map(job => {
      const localProgress = transferring[job.id]
      const percent = job.size ? Math.min(100, Math.round(job.bytesTransferred / job.size * 100)) : 0
      return <tr key={job.id}>
        <td><span className="job-file"><span className="file-icon">{fileKind(job.mimeType) === 'Video' ? <FileVideo size={16} /> : <FileImage size={16} />}</span><span><strong>{job.filename}</strong><small>{job.groupName || 'Upload'} · {formatBytes(job.size - job.bytesTransferred)} remaining</small></span></span></td>
        <td><span className="account-inline">{job.provider} · {job.accountEmail}<small className="job-group">{job.groupName}</small></span></td>
        <td><span className={`job-status ${job.status.toLowerCase()}`}>{job.status}</span>{job.error && <small className="job-error">{job.error}</small>}</td>
        <td><div className="progress-cell"><div className="progress-track"><span style={{ width: `${localProgress ?? percent}%` }} /></div><small>{localProgress !== undefined ? `${directTransfers[job.id] ? 'Sending directly to provider' : 'Sending to server'} ${localProgress}%` : `${percent}% provider-confirmed`}{uploadRates[job.id]?.bytesPerSecond ? ` · ${formatBytes(uploadRates[job.id].bytesPerSecond)}/s` : ''}</small></div></td>
        <td>{dateTime(job.startedAt)}{job.completedAt && <small className="completion-time">Done {dateTime(job.completedAt)}</small>}</td>
        <td>{['Failed', 'Verifying'].includes(job.status) && job.providerFileId
          ? <button className="retry-button" onClick={() => onVerify(job)}>Verify file</button>
          : job.resumable && ['Uploading', 'Failed'].includes(job.status)
            ? <button className="retry-button" onClick={() => onRetry(job)}>Resume</button>
            : job.status === 'Failed'
              ? <button className="retry-button" onClick={() => onRetry(job)}>Retry</button>
              : null}</td>
      </tr>
    })}
  </tbody></table></div>
}

function StoragePage({ providers, accounts, media, defaultUploadAccountId, managementEnabled, providerAction, onConnect, onDisconnect, onDefaultChange }: {
  providers: ProviderInfo[]; accounts: Account[]; media: Media[]; defaultUploadAccountId: string | null
  managementEnabled: boolean
  providerAction: string; onConnect: (id: string) => void
  onDisconnect: (accountId: string) => void; onDefaultChange: (accountId: string) => void
}) {
  const availableAccounts = accounts.filter(account => account.status === 'connected')
  return <div className="storage-page">
    <div className="page-intro"><div><h2>Storage locations</h2><p>Quota and account identity are read from each connected provider. Unavailable figures are not estimated.</p></div></div>
    {managementEnabled && <section className="default-destination">
      <div><strong>Default upload destination</strong><span>Used for direct-upload preparation when no account is specified. A request can override it with another connected account.</span></div>
      <select
        aria-label="Default upload destination"
        value={defaultUploadAccountId ?? ''}
        disabled={!availableAccounts.length || providerAction === 'default'}
        onChange={event => onDefaultChange(event.target.value)}
      >
        <option value="">No default selected</option>
        {availableAccounts.map(account => <option value={account.id} key={account.id}>{account.providerName} — {account.email}</option>)}
      </select>
    </section>}
    <div className="provider-list">{providers.map(provider => {
      const connected = accounts.filter(account => account.provider === provider.id)
      const activeCount = connected.filter(account => account.status === 'connected').length
      const connectionLabel = connected.length
        ? activeCount === connected.length
          ? `${activeCount} connected account${activeCount === 1 ? '' : 's'}`
          : `${activeCount} connected · ${connected.length - activeCount} need attention`
        : provider.configured ? 'Not connected' : 'Not configured on server'
      return <section className="provider-card" key={provider.id}>
        <div className="provider-card-heading"><ProviderIcon provider={provider.id} /><div><h3>{provider.name}</h3><span>{connectionLabel}</span></div>
          <button className="secondary-button" disabled={!provider.configured} onClick={() => onConnect(provider.id)}>{provider.configured ? <><Plus size={15} /> Connect account</> : 'Setup required'}</button>
        </div>
        {connected.map(account => <div className="provider-account" key={account.id}>
          <div className="account-summary">
            <strong>{account.displayName ? `${account.displayName} · ${account.email}` : account.email}</strong>
            <span className={`verified-tag ${account.status === 'connected' ? '' : 'stale'}`}>
              {account.status === 'connected' ? <CheckCircle2 size={13} /> : <CircleAlert size={13} />}
              {account.status === 'connected' ? (account.figuresVerified ? 'Connected · verified' : 'Connected · sync required') : account.status === 'reconnect_required' ? 'Reconnect required' : 'Sync unavailable'}
            </span>
          </div>
          <div className="quota">
            <span>Used <b>{account.figuresVerified ? formatBytes(account.storageUsed) : account.lastSyncedAt ? `Last verified: ${formatBytes(account.storageUsed)}` : 'Unavailable'}</b></span>
            <span>Available <b>{account.figuresVerified ? formatBytes(account.storageAvailable) : account.lastSyncedAt ? `Last verified: ${formatBytes(account.storageAvailable)}` : 'Unavailable'}</b></span>
            <span>Indexed files <b>{media.filter(file => file.accountId === account.id).length}</b></span>
            <span>Photos <b>{media.filter(file => file.accountId === account.id && fileKind(file.mimeType) === 'Photo').length}</b></span>
            <span>Videos <b>{media.filter(file => file.accountId === account.id && fileKind(file.mimeType) === 'Video').length}</b></span>
            <span>Last sync <b>{dateTime(account.lastSyncedAt)}</b></span>
          </div>
          {account.storageTotal !== null && account.storageUsed !== null && <div className="quota-bar"><span style={{ width: `${Math.min(100, account.storageUsed / account.storageTotal * 100)}%` }} /></div>}
          {managementEnabled && <div className="provider-account-actions">
            <button
              className="secondary-button"
              disabled={account.status !== 'connected' || defaultUploadAccountId === account.id || providerAction !== ''}
              onClick={() => onDefaultChange(account.id)}
            >{defaultUploadAccountId === account.id ? 'Default destination' : 'Set as default'}</button>
            <button
              className="secondary-button disconnect-button"
              disabled={providerAction !== ''}
              onClick={() => onDisconnect(account.id)}
            >{providerAction === account.id ? 'Disconnecting…' : 'Disconnect'}</button>
          </div>}
        </div>)}
      </section>
    })}</div>
  </div>
}

function MediaDetails({ item, directUploadsEnabled, onClose, onDownload, onDelete }: {
  item: Media; directUploadsEnabled: boolean; onClose: () => void; onDownload: () => void
  onDelete: (item: Media, deleteFromProvider: boolean) => void
}) {
  const [preview, setPreview] = useState<{ mediaId: string; url?: string; error?: string } | null>(null)
  const previewRefreshCount = useRef(0)
  const previewUrl = preview?.mediaId === item.id ? preview.url : ''
  const previewError = preview?.mediaId === item.id ? preview.error : ''
  const isImage = item.mimeType.startsWith('image/')
  const isVideo = item.mimeType.startsWith('video/')
  useEffect(() => {
    if (!directUploadsEnabled) return
    let active = true
    previewRefreshCount.current = 0
    void request<{ url: string }>(`/api/media/${encodeURIComponent(item.id)}/link`)
      .then(result => { if (active) setPreview({ mediaId: item.id, url: result.url }) })
      .catch(cause => {
        if (active) setPreview({
          mediaId: item.id,
          error: cause instanceof Error ? cause.message : 'A direct preview link is unavailable',
        })
      })
    return () => { active = false }
  }, [directUploadsEnabled, item.id])
  const refreshPreviewLink = async () => {
    if (!directUploadsEnabled || previewRefreshCount.current >= 1) return
    previewRefreshCount.current++
    try {
      const result = await request<{ url: string }>(`/api/media/${encodeURIComponent(item.id)}/link`)
      setPreview({ mediaId: item.id, url: result.url })
    } catch (cause) {
      setPreview({
        mediaId: item.id,
        error: cause instanceof Error ? cause.message : 'A refreshed provider link is unavailable',
      })
    }
  }
  return <div className="drawer-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
    <aside className="details-drawer">
      <header><h2>Original file details</h2><button className="icon-button" onClick={onClose}><X size={18} /></button></header>
      <div className="original-preview">
        {isImage && (!directUploadsEnabled || previewUrl)
          ? <img src={directUploadsEnabled ? previewUrl : `/api/media/${encodeURIComponent(item.id)}/content`} alt={item.filename} referrerPolicy="no-referrer" onError={() => { void refreshPreviewLink() }} />
          : isVideo && (!directUploadsEnabled || previewUrl)
            ? <video src={directUploadsEnabled ? previewUrl : `/api/media/${encodeURIComponent(item.id)}/content`} controls preload="metadata" onError={() => { void refreshPreviewLink() }} />
            : <FileImage size={34} />}
        {directUploadsEnabled && previewError && <p className="preview-error">{previewError}</p>}
        <button className="primary-button" onClick={onDownload}><Download size={15} /> Download original</button>
      </div>
      {directUploadsEnabled && <div className="media-delete-actions">
        <button className="secondary-button" onClick={() => onDelete(item, false)}>Remove Tlotlang metadata only</button>
        <button className="secondary-button disconnect-button" onClick={() => onDelete(item, true)}>Delete file from {item.provider}</button>
      </div>}
      <section className="detail-section"><h3>{item.filename}</h3><span className="verified-tag"><CheckCircle2 size={13} />Provider file ID, name and size verified</span>
        <dl><dt>Original filename</dt><dd>{item.filename}</dd><dt>File type</dt><dd>{item.mimeType}</dd><dt>File size</dt><dd>{formatBytes(item.size)}</dd><dt>Date uploaded</dt><dd>{dateTime(item.uploadedAt)}</dd><dt>Internal file ID</dt><dd>{item.id}</dd><dt>Browser SHA-256</dt><dd className="break-all">{item.checksum}</dd><dt>Provider integrity</dt><dd className="break-all">{item.providerChecksum ? `${item.providerChecksumType}: ${item.providerChecksum}` : 'Not provided by provider'}</dd></dl>
      </section>
      <section className="detail-section"><h3>Storage location</h3><dl><dt>Provider</dt><dd>{item.provider}</dd><dt>Connected account</dt><dd>{item.accountEmail}</dd><dt>Folder / path</dt><dd>{item.folder || '/'}</dd><dt>Provider file ID</dt><dd className="break-all">{item.providerFileId}</dd><dt>Verification</dt><dd>{item.verificationStatus}</dd></dl></section>
    </aside>
  </div>
}

function UploadDialog({ accounts, pendingFiles, plan, groups, mode, busy, hashProgress, picker, onPick, onCalculate, onStart, onCancel, canCancelDirect, onClose, onToggleFile, onDestination }: {
  accounts: Account[]; pendingFiles: PendingFile[]; plan: PlannedJob[]; groups: AllocationGroup[]
  mode: 'select' | 'preview' | 'running'; busy: boolean; hashProgress: { name: string; progress: number } | null
  picker: RefObject<HTMLInputElement | null>; onPick: (files: FileList | null) => void; onCalculate: (files?: PendingFile[]) => void
  onStart: (groupNames: Record<string, string>) => void; onCancel: () => void; canCancelDirect: boolean
  onClose: () => void; onToggleFile: (id: string) => void; onDestination: (group: AllocationGroup, id: string) => void
}) {
  const [expanded, setExpanded] = useState<string[]>([])
  const [groupNames, setGroupNames] = useState<Record<string, string>>({})
  const included = pendingFiles.filter(file => file.included)
  const rejected = plan.filter(file => !file.accepted)
  const totalSize = included.reduce((sum, file) => sum + file.file.size, 0)
  return <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose() }}>
    <div className="upload-modal">
      <header className="modal-heading"><div><h2>Bulk upload</h2><p>Original files are uploaded without conversion or compression.</p></div><button className="icon-button" onClick={onClose} disabled={busy}><X size={18} /></button></header>
      <input ref={picker} hidden type="file" multiple accept="image/heic,image/heif,image/jpeg,image/png,video/quicktime,video/mp4,.heic,.heif,.jpg,.jpeg,.png,.mov,.mp4" onChange={event => { onPick(event.target.files); event.currentTarget.value = '' }} />
      {mode === 'select' && <>
        <button className="file-picker" onClick={() => picker.current?.click()}><Upload size={22} /><strong>Select photos and videos</strong><span>Choose multiple original files from this device</span></button>
        {hashProgress && <div className="hashing"><span>Fingerprinting {hashProgress.name}</span><div className="progress-track"><span style={{ width: `${hashProgress.progress}%` }} /></div></div>}
        {pendingFiles.length > 0 && <div className="selection-summary"><strong>{included.length} of {pendingFiles.length} included</strong><span>{formatBytes(totalSize)} · SHA-256 checked locally</span></div>}
        {!!pendingFiles.length && <div className="selected-files">{pendingFiles.map(file => <div className="selected-file" key={file.clientId}>
          <input type="checkbox" checked={file.included} onChange={() => onToggleFile(file.clientId)} />
          {fileKind(file.file.type) === 'Video' ? <FileVideo size={16} /> : <FileImage size={16} />}
          <span><strong>{file.file.name}</strong><small>{extension(file.file.name)} · {dateTime(file.file.lastModified)}</small></span><b>{formatBytes(file.file.size)}</b>
        </div>)}</div>}
        <div className="notice">File bytes upload directly from this browser to the selected provider. Keep this page open; mobile browsers may pause transfers when backgrounded or closed.</div>
      </>}
      {mode === 'preview' && <>
        <div className="allocation-summary"><strong>{included.length} files · {formatBytes(totalSize)}</strong><span>Each file stays with the selected destination. The provider confirms whether it can accept the upload.</span></div>
        <div className="group-list">{groups.map(group => {
          const isExpanded = expanded.includes(group.key)
          return <article className="group-card" key={group.key}>
            <div className="group-top"><button className="expand-button" onClick={() => setExpanded(current => isExpanded ? current.filter(key => key !== group.key) : [...current, group.key])}>{isExpanded ? '−' : '+'}</button>
              <div className="group-main"><input value={groupNames[group.key] ?? group.name} onChange={event => setGroupNames(current => ({ ...current, [group.key]: event.target.value }))} aria-label="Group name" /><span>{group.files.length} files · {formatBytes(group.totalBytes)}</span></div>
              <select value={group.account.id} onChange={event => onDestination(group, event.target.value)} aria-label="Destination account">
                {accounts.map(account => <option value={account.id} key={account.id}>{account.providerName} — {account.email} ({formatBytes(account.storageAvailable)} free)</option>)}
              </select>
            </div>
            {isExpanded && <div className="group-files">{group.files.map(file => <div key={file.clientId}><span>{file.filename}</span><span>{formatBytes(file.size)}</span><button onClick={() => onToggleFile(file.clientId)}>Exclude</button></div>)}</div>}
          </article>
        })}</div>
        {rejected.length > 0 && <div className="rejected-files"><strong>{rejected.length} files cannot be allocated</strong>{rejected.map(file => <span key={file.clientId}>{file.filename}: {file.error}</span>)}</div>}
        <button className="text-button recalculate" onClick={() => onCalculate()} disabled={busy}><RefreshCw size={14} /> Recheck destinations</button>
      </>}
      {mode === 'running' && <div className="running-note"><CheckCircle2 size={20} /><strong>Uploads started</strong><span>Per-file provider progress and verification are visible in Live upload activity.</span></div>}
      <footer className="modal-footer">
        {mode === 'select' && <><button className="secondary-button" onClick={onClose} disabled={busy}>Cancel</button><button className="primary-button" onClick={() => onCalculate()} disabled={!included.length || busy || Boolean(hashProgress)}>{busy ? <LoaderCircle className="spin" size={15} /> : <HardDrive size={15} />} Review destinations</button></>}
        {mode === 'preview' && <><button className="secondary-button" onClick={() => onCalculate()} disabled={busy}>Recheck destinations</button><button className="primary-button" onClick={() => onStart(groupNames)} disabled={busy || !groups.length}>{busy ? <LoaderCircle className="spin" size={15} /> : <Upload size={15} />} Start {plan.filter(file => file.accepted).length} uploads</button></>}
        {mode === 'running' && <>
          {busy && canCancelDirect && <button className="secondary-button disconnect-button" onClick={onCancel}>Cancel current upload</button>}
          {!busy && <button className="secondary-button" onClick={onClose}>Close monitor</button>}
        </>}
      </footer>
    </div>
  </div>
}
