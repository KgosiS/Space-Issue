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
}
type Job = {
  id: string; batchId: string; filename: string; mimeType: string; size: number
  checksum: string; status: string; bytesTransferred: number; error: string | null
  startedAt: number; completedAt: number | null; provider: string; accountEmail: string
  accountId: string; groupName: string; providerFileId: string | null
}
type Bootstrap = { accounts: Account[]; media: Media[]; jobs: Job[]; providers: ProviderInfo[]; serverTime: number }
type Page = 'Dashboard' | 'Library' | 'Storage locations' | 'Upload history'
type PendingFile = { clientId: string; file: File; checksum: string; included: boolean; accountId: string }
type PlannedJob = { clientId: string; filename: string; size: number; checksum: string; accepted: boolean; error?: string; account?: { id: string; provider: string; providerName: string; email: string } }
type AllocationGroup = { key: string; name: string; account: NonNullable<PlannedJob['account']>; files: PlannedJob[]; totalBytes: number }
type AuthMode = 'login' | 'register' | 'forgot' | 'reset' | 'verify'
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
  const [health, setHealth] = useState<{ emailConfigured: boolean; googleAuthConfigured: boolean; encryptionConfigured: boolean; providers: ProviderInfo[] } | null>(null)
  const [authMode, setAuthMode] = useState<AuthMode>(() => {
    const params = new URLSearchParams(window.location.search)
    return params.has('verify_email') ? 'verify' : params.has('reset_password') ? 'reset' : 'login'
  })
  const [authNotice, setAuthNotice] = useState('')
  const [authToken, setAuthToken] = useState(() => new URLSearchParams(window.location.search).get('reset_password') ?? '')
  const [data, setData] = useState<Bootstrap | null>(null)
  const [page, setPage] = useState<Page>('Dashboard')
  const [error, setError] = useState(() => {
    const authError = new URLSearchParams(window.location.search).get('auth_error')
    return authError ? authErrorMessages[authError] ?? 'Sign-in could not be completed.' : ''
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
  const [selectedMedia, setSelectedMedia] = useState<Media | null>(null)
  const [syncing, setSyncing] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [uploadRates, setUploadRates] = useState<Record<string, { bytesPerSecond: number; bytesTransferred: number; sampledAt: number }>>({})
  const [retryTarget, setRetryTarget] = useState<Job | null>(null)
  const [historyJobs, setHistoryJobs] = useState<Job[]>([])
  const [historyOffset, setHistoryOffset] = useState(0)
  const [historyHasMore, setHistoryHasMore] = useState(false)
  const [historyTotal, setHistoryTotal] = useState(0)
  const picker = useRef<HTMLInputElement>(null)
  const retryPicker = useRef<HTMLInputElement>(null)
  const authLinkProcessed = useRef(false)

  const loadData = useCallback(async () => {
    const fresh = await request<Bootstrap>('/api/bootstrap')
    setData(fresh)
    return fresh
  }, [])

  const loadSession = useCallback(async () => {
    try {
      const session = await request<{ csrfToken: string }>('/api/auth/session')
      setCsrfToken(session.csrfToken)
      setAuthenticated(true)
      await loadData()
    } catch {
      setAuthenticated(false)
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
  const connectedAccounts = accounts.filter(account => account.status !== 'disconnected')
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
        const result = await request<{ csrfToken: string }>('/api/auth/login', '', {
          method: 'POST',
          body: JSON.stringify({ email: values.get('email'), password: values.get('password') }),
        })
        setCsrfToken(result.csrfToken)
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
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Allocation could not be calculated') }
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
      const item: PendingFile = { clientId: crypto.randomUUID(), file: selectedFile, checksum, included: true, accountId: target.accountId }
      setPendingFiles([item])
      setUploadOpen(true)
      setUploadMode('select')
      await calculatePlan([item])
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not retry this file')
    } finally { setHashProgress(null) }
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
        try { await uploadOne(job, source.file) }
        catch (cause) { failed.push(`${job.filename}: ${cause instanceof Error ? cause.message : 'Upload failed'}`) }
        await loadData().catch(() => {})
      }
      await loadData()
      if (failed.length) setError(`Some files failed: ${failed.join('; ')}`)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Could not start upload batch') }
    finally { setBusy(false) }
  }

  const download = (item: Media) => {
    const link = document.createElement('a')
    link.href = `/api/media/${item.id}/download`
    link.download = item.filename
    document.body.append(link)
    link.click()
    link.remove()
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
          {(['Dashboard', 'Library', 'Storage locations', 'Upload history'] as const).map(item => (
            <button key={item} className={page === item ? 'active' : ''} onClick={() => {
              setPage(item)
              setMobileNavOpen(false)
              if (item === 'Upload history') void loadHistory(0)
            }}>
              {item === 'Dashboard' ? <HardDrive size={17} /> : item === 'Library' ? <ImageIcon size={17} /> : item === 'Upload history' ? <Archive size={17} /> : <Cloud size={17} />}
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
              <JobsTable jobs={jobs.slice(0, 8)} transferring={transferring} uploadRates={uploadRates} onRetry={job => { setRetryTarget(job); retryPicker.current?.click() }} onVerify={verifyFailedJob} />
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
            <JobsTable jobs={historyJobs} transferring={transferring} uploadRates={uploadRates} onRetry={job => { setRetryTarget(job); retryPicker.current?.click() }} onVerify={verifyFailedJob} />
            {!historyJobs.length && <EmptyState title="No uploads yet" description="Upload jobs remain available here after you leave the dashboard." />}
            {historyHasMore && <div className="history-more"><button className="secondary-button" onClick={() => loadHistory(historyOffset)}>Load older uploads</button></div>}
          </section>}

          {page === 'Storage locations' && <StoragePage providers={providers} accounts={accounts} media={media} onConnect={connectProvider} />}
        </div>
      </main>

      {selectedMedia && <MediaDetails item={selectedMedia} onClose={() => setSelectedMedia(null)} onDownload={() => download(selectedMedia)} />}
      {uploadOpen && <UploadDialog
        accounts={connectedAccounts} pendingFiles={pendingFiles}
        plan={plan} groups={groups} mode={uploadMode} busy={busy} hashProgress={hashProgress}
        picker={picker} onPick={selectFiles} onCalculate={calculatePlan} onStart={startUploads}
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
        : mode === 'verify' ? 'Verifying your email'
          : 'Sign in to your private library'
  const description = mode === 'register' ? 'Create an account to securely store your library.'
    : mode === 'forgot' ? 'We’ll email a reset link if an eligible account exists.'
      : mode === 'reset' ? 'Choose a new password of at least 12 characters.'
        : mode === 'verify' ? 'Please wait while we validate your verification link.'
          : 'Your files and storage connections are private to your account.'
  return <div className="login-page">
    <div className="login-card">
      <div className="brand login-brand"><div className="brand-mark"><Cloud size={20} /></div><span>Nimbus</span></div>
      <h1>{heading}</h1>
      <p>{description}</p>
      {!health && <div className="setup-notice"><CircleAlert size={17} /><span>The application server is unreachable. Start the API server before signing in.</span></div>}
      {health && !health.emailConfigured && ['register', 'forgot'].includes(mode) && <div className="setup-notice"><CircleAlert size={17} /><span>Email delivery is not configured. Set <code>RESEND_API_KEY</code> and <code>EMAIL_FROM</code> on the server.</span></div>}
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
        {['login', 'register', 'reset'].includes(mode) && <>
          <label htmlFor="password">{mode === 'login' ? 'Password' : 'Password (12+ characters)'}</label>
          <input id="password" name="password" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={mode === 'login' ? undefined : 12} required />
        </>}
        {['register', 'reset'].includes(mode) && <>
          <label htmlFor="confirm-password">Confirm password</label>
          <input id="confirm-password" name="confirmPassword" type="password" autoComplete="new-password" minLength={12} required />
        </>}
        <button className="primary-button" disabled={busy || (mode === 'register' && !health?.emailConfigured)}>
          {busy ? <LoaderCircle className="spin" size={15} /> : null}
          {busy ? 'Please wait…' : mode === 'register' ? 'Create account' : mode === 'forgot' ? 'Send reset link' : mode === 'reset' ? 'Update password' : 'Sign in securely'}
        </button>
      </form>}
      {health?.googleAuthConfigured && ['login', 'register'].includes(mode) && <a className="google-button" href="/api/auth/google/start">Continue with Google</a>}
      {mode === 'login' && <div className="auth-links"><button onClick={() => onModeChange('forgot')}>Forgot password?</button><button onClick={() => onModeChange('register')}>Create an account</button></div>}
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

function JobsTable({ jobs, transferring, uploadRates, onRetry, onVerify }: { jobs: Job[]; transferring: Record<string, number>; uploadRates: Record<string, { bytesPerSecond: number; sampledAt: number }>; onRetry: (job: Job) => void; onVerify: (job: Job) => void }) {
  if (!jobs.length) return null
  return <div className="table-scroll"><table><thead><tr><th>File</th><th>Destination account</th><th>Status</th><th>Progress</th><th>Started / completed</th><th>Recovery</th></tr></thead><tbody>
    {jobs.map(job => {
      const localProgress = transferring[job.id]
      const percent = job.size ? Math.min(100, Math.round(job.bytesTransferred / job.size * 100)) : 0
      return <tr key={job.id}>
        <td><span className="job-file"><span className="file-icon">{fileKind(job.mimeType) === 'Video' ? <FileVideo size={16} /> : <FileImage size={16} />}</span><span><strong>{job.filename}</strong><small>{job.groupName || 'Upload'} · {formatBytes(job.size - job.bytesTransferred)} remaining</small></span></span></td>
        <td><span className="account-inline">{job.provider} · {job.accountEmail}<small className="job-group">{job.groupName}</small></span></td>
        <td><span className={`job-status ${job.status.toLowerCase()}`}>{job.status}</span>{job.error && <small className="job-error">{job.error}</small>}</td>
        <td><div className="progress-cell"><div className="progress-track"><span style={{ width: `${localProgress ?? percent}%` }} /></div><small>{localProgress !== undefined ? `Sending to server ${localProgress}%` : `${percent}% provider-confirmed`}{uploadRates[job.id]?.bytesPerSecond ? ` · ${formatBytes(uploadRates[job.id].bytesPerSecond)}/s` : ''}</small></div></td>
        <td>{dateTime(job.startedAt)}{job.completedAt && <small className="completion-time">Done {dateTime(job.completedAt)}</small>}</td>
        <td>{job.status === 'Failed' && (job.providerFileId ? <button className="retry-button" onClick={() => onVerify(job)}>Verify file</button> : <button className="retry-button" onClick={() => onRetry(job)}>Retry</button>)}</td>
      </tr>
    })}
  </tbody></table></div>
}

function StoragePage({ providers, accounts, media, onConnect }: { providers: ProviderInfo[]; accounts: Account[]; media: Media[]; onConnect: (id: string) => void }) {
  return <div className="storage-page">
    <div className="page-intro"><div><h2>Storage locations</h2><p>Quota and account identity are read from each connected provider. Unavailable figures are not estimated.</p></div></div>
    <div className="provider-list">{providers.map(provider => {
      const connected = accounts.filter(account => account.provider === provider.id)
      return <section className="provider-card" key={provider.id}>
        <div className="provider-card-heading"><ProviderIcon provider={provider.id} /><div><h3>{provider.name}</h3><span>{connected.length ? `${connected.length} connected account${connected.length === 1 ? '' : 's'}` : provider.configured ? 'Not connected' : 'Not configured on server'}</span></div>
          <button className="secondary-button" disabled={!provider.configured} onClick={() => onConnect(provider.id)}>{provider.configured ? <><Plus size={15} /> Connect account</> : 'Setup required'}</button>
        </div>
        {connected.map(account => <div className="provider-account" key={account.id}>
          <div className="account-summary"><strong>{account.email}</strong><span className={`verified-tag ${account.figuresVerified ? '' : 'stale'}`}><CheckCircle2 size={13} />{account.figuresVerified ? 'Verified figures' : 'Unavailable / sync required'}</span></div>
          <div className="quota">
            <span>Used <b>{account.figuresVerified ? formatBytes(account.storageUsed) : account.lastSyncedAt ? `Last verified: ${formatBytes(account.storageUsed)}` : 'Unavailable'}</b></span>
            <span>Available <b>{account.figuresVerified ? formatBytes(account.storageAvailable) : account.lastSyncedAt ? `Last verified: ${formatBytes(account.storageAvailable)}` : 'Unavailable'}</b></span>
            <span>Indexed files <b>{media.filter(file => file.accountId === account.id).length}</b></span>
            <span>Photos <b>{media.filter(file => file.accountId === account.id && fileKind(file.mimeType) === 'Photo').length}</b></span>
            <span>Videos <b>{media.filter(file => file.accountId === account.id && fileKind(file.mimeType) === 'Video').length}</b></span>
            <span>Last sync <b>{dateTime(account.lastSyncedAt)}</b></span>
          </div>
          {account.storageTotal !== null && account.storageUsed !== null && <div className="quota-bar"><span style={{ width: `${Math.min(100, account.storageUsed / account.storageTotal * 100)}%` }} /></div>}
        </div>)}
      </section>
    })}</div>
  </div>
}

function MediaDetails({ item, onClose, onDownload }: { item: Media; onClose: () => void; onDownload: () => void }) {
  const isImage = item.mimeType.startsWith('image/')
  const isVideo = item.mimeType.startsWith('video/')
  return <div className="drawer-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
    <aside className="details-drawer">
      <header><h2>Original file details</h2><button className="icon-button" onClick={onClose}><X size={18} /></button></header>
      <div className="original-preview">
        {isImage ? <img src={`/api/media/${item.id}/content`} alt={item.filename} /> : isVideo ? <video src={`/api/media/${item.id}/content`} controls /> : <FileImage size={34} />}
        <button className="primary-button" onClick={onDownload}><Download size={15} /> Download original</button>
      </div>
      <section className="detail-section"><h3>{item.filename}</h3><span className="verified-tag"><CheckCircle2 size={13} />Provider-confirmed and verified</span>
        <dl><dt>Original filename</dt><dd>{item.filename}</dd><dt>File type</dt><dd>{item.mimeType}</dd><dt>File size</dt><dd>{formatBytes(item.size)}</dd><dt>Date uploaded</dt><dd>{dateTime(item.uploadedAt)}</dd><dt>Internal file ID</dt><dd>{item.id}</dd><dt>SHA-256</dt><dd className="break-all">{item.checksum}</dd></dl>
      </section>
      <section className="detail-section"><h3>Storage location</h3><dl><dt>Provider</dt><dd>{item.provider}</dd><dt>Connected account</dt><dd>{item.accountEmail}</dd><dt>Folder / path</dt><dd>{item.folder || '/'}</dd><dt>Provider file ID</dt><dd className="break-all">{item.providerFileId}</dd><dt>Verification</dt><dd>{item.verificationStatus}</dd></dl></section>
    </aside>
  </div>
}

function UploadDialog({ accounts, pendingFiles, plan, groups, mode, busy, hashProgress, picker, onPick, onCalculate, onStart, onClose, onToggleFile, onDestination }: {
  accounts: Account[]; pendingFiles: PendingFile[]; plan: PlannedJob[]; groups: AllocationGroup[]
  mode: 'select' | 'preview' | 'running'; busy: boolean; hashProgress: { name: string; progress: number } | null
  picker: RefObject<HTMLInputElement | null>; onPick: (files: FileList | null) => void; onCalculate: (files?: PendingFile[]) => void
  onStart: (groupNames: Record<string, string>) => void; onClose: () => void; onToggleFile: (id: string) => void; onDestination: (group: AllocationGroup, id: string) => void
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
        <div className="notice">The browser must remain open during an upload. iPhone Safari may suspend transfers when backgrounded or closed.</div>
      </>}
      {mode === 'preview' && <>
        <div className="allocation-summary"><strong>{included.length} files · {formatBytes(totalSize)}</strong><span>Allocation recalculated from current provider quota before upload.</span></div>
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
        <button className="text-button recalculate" onClick={() => onCalculate()} disabled={busy}><RefreshCw size={14} /> Recalculate storage allocation</button>
      </>}
      {mode === 'running' && <div className="running-note"><CheckCircle2 size={20} /><strong>Uploads started</strong><span>Per-file provider progress and verification are visible in Live upload activity.</span></div>}
      <footer className="modal-footer">
        {mode === 'select' && <><button className="secondary-button" onClick={onClose} disabled={busy}>Cancel</button><button className="primary-button" onClick={() => onCalculate()} disabled={!included.length || busy || Boolean(hashProgress)}>{busy ? <LoaderCircle className="spin" size={15} /> : <HardDrive size={15} />} Review real allocation</button></>}
        {mode === 'preview' && <><button className="secondary-button" onClick={() => onCalculate()} disabled={busy}>Refresh capacity</button><button className="primary-button" onClick={() => onStart(groupNames)} disabled={busy || !groups.length}>{busy ? <LoaderCircle className="spin" size={15} /> : <Upload size={15} />} Start {plan.filter(file => file.accepted).length} uploads</button></>}
        {mode === 'running' && <button className="secondary-button" onClick={onClose}>Close monitor</button>}
      </footer>
    </div>
  </div>
}
