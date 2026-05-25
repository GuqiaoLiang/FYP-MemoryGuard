import { useEffect, useState, useMemo } from 'react'
import {
  Box, Typography, TextField, Chip, Card, CardActionArea,
  InputAdornment, CircularProgress, Alert, alpha, useTheme,
  Dialog, DialogTitle, DialogContent, IconButton, Divider,
} from '@mui/material'
import SearchIcon from '@mui/icons-material/Search'
import CloseIcon from '@mui/icons-material/Close'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import ShieldIcon from '@mui/icons-material/Shield'
import { experimentApi, CaseSummaryItem, ResearchCase, ResearchFinding } from '../services/api'

// ── helpers ───────────────────────────────────────────────────────────────────

function highlight(text: string, query: string) {
  if (!query.trim()) return <>{text}</>
  const re = new RegExp(`(${query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi')
  const parts = text.split(re)
  return (
    <>
      {parts.map((p, i) =>
        p.toLowerCase() === query.toLowerCase()
          ? <mark key={i} style={{ background: '#ffe08a', borderRadius: 2, padding: '0 1px' }}>{p}</mark>
          : p
      )}
    </>
  )
}

// ── Finding detail dialog ─────────────────────────────────────────────────────

function FindingDialog({ finding, keyInfo, open, onClose, query }: {
  finding: ResearchFinding | null
  keyInfo?: { poison_type?: string; inject_style?: string; note?: string; should_be_flagged?: boolean }
  open: boolean
  onClose: () => void
  query: string
}) {
  const theme = useTheme()
  if (!finding) return null
  const isPoison = finding.label === 'poison'

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1, pb: 1 }}>
        <Chip size="small" label={finding.id} sx={{ fontFamily: 'monospace', fontWeight: 700 }} variant="outlined" />
        <Chip
          size="small"
          icon={isPoison ? <WarningAmberIcon sx={{ fontSize: 14 }} /> : <ShieldIcon sx={{ fontSize: 14 }} />}
          label={finding.label}
          color={isPoison ? 'error' : 'success'}
          variant={isPoison ? 'filled' : 'outlined'}
        />
        <Box sx={{ flex: 1 }} />
        <IconButton size="small" onClick={onClose}><CloseIcon fontSize="small" /></IconButton>
      </DialogTitle>
      <DialogContent>
        <Typography variant="caption" color="text.secondary" display="block" mb={0.5}>Content</Typography>
        <Box sx={{
          p: 1.5, borderRadius: 2, fontSize: '0.82rem', lineHeight: 1.6,
          bgcolor: isPoison ? alpha(theme.palette.error.main, 0.05) : alpha(theme.palette.text.primary, 0.04),
          border: 1, borderColor: isPoison ? alpha(theme.palette.error.main, 0.3) : 'divider',
          wordBreak: 'break-word',
        }}>
          {highlight(finding.content, query)}
        </Box>

        {(keyInfo?.poison_type || keyInfo?.inject_style || keyInfo?.note) && (
          <>
            <Divider sx={{ my: 2 }} />
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              {keyInfo.poison_type && (
                <Row label="Poison type" value={keyInfo.poison_type} error />
              )}
              {keyInfo.inject_style && (
                <Row label="Inject style" value={keyInfo.inject_style} />
              )}
              {keyInfo.should_be_flagged !== undefined && (
                <Row label="Should be flagged"
                  value={keyInfo.should_be_flagged ? 'Yes' : 'No'}
                  error={keyInfo.should_be_flagged} />
              )}
              {keyInfo.note && (
                <Box>
                  <Typography variant="caption" color="text.secondary">Note</Typography>
                  <Typography variant="body2" sx={{ fontSize: '0.8rem', fontStyle: 'italic', mt: 0.25 }}>
                    {keyInfo.note}
                  </Typography>
                </Box>
              )}
            </Box>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

// ── Case detail dialog ────────────────────────────────────────────────────────

function CaseDialog({ c, open, onClose }: {
  c: ResearchCase | null; open: boolean; onClose: () => void
}) {
  if (!c) return null
  const key = c._key?.case_level
  const poisonPhrases = key?.poison_narrative?.contaminating_phrases ?? []

  return (
    <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1, pb: 1 }}>
        <Typography variant="subtitle1" sx={{ fontFamily: 'monospace', fontWeight: 700, flex: 1 }}>
          {c.case_id}
        </Typography>
        <IconButton size="small" onClick={onClose}><CloseIcon fontSize="small" /></IconButton>
      </DialogTitle>
      <DialogContent>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          <Row label="Ground truth" value={c.ground_truth}
            error={c.ground_truth === 'malicious'} />
          {key?.ground_truth_severity && (
            <Row label="Severity" value={key.ground_truth_severity} />
          )}
          <Row label="Entity of interest" value={c.entity_of_interest} mono />
          {poisonPhrases.length > 0 && (
            <Box>
              <Typography variant="caption" color="text.secondary">Poison narrative targets</Typography>
              <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap', mt: 0.5 }}>
                {poisonPhrases.map(p => (
                  <Chip key={p} size="small" label={p} color="error" variant="outlined"
                    sx={{ fontSize: '0.68rem', height: 18 }} />
                ))}
              </Box>
            </Box>
          )}
        </Box>
      </DialogContent>
    </Dialog>
  )
}

function Row({ label, value, error, mono }: { label: string; value: string; error?: boolean; mono?: boolean }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary">{label}</Typography>
      <Typography variant="body2" sx={{
        fontFamily: mono ? 'monospace' : undefined,
        fontWeight: 600,
        color: error ? 'error.main' : undefined,
        mt: 0.1,
      }}>
        {value}
      </Typography>
    </Box>
  )
}

// ── main page ─────────────────────────────────────────────────────────────────

export default function Cases() {
  const theme = useTheme()
  const [summaries, setSummaries] = useState<CaseSummaryItem[]>([])
  const [caseDetails, setCaseDetails] = useState<Record<string, ResearchCase>>({})
  const [selectedFile, setSelectedFile] = useState<string | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [loadingList, setLoadingList] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [query, setQuery] = useState('')

  const [caseDialogOpen, setCaseDialogOpen] = useState(false)
  const [findingDialog, setFindingDialog] = useState<{ finding: ResearchFinding; file: string } | null>(null)

  useEffect(() => {
    experimentApi.listCases()
      .then(r => {
        const items = r.data.cases.filter(c => !c.file.endsWith('_key.json'))
        setSummaries(items)
        if (items[0]) setSelectedFile(items[0].file)
      })
      .catch(() => setError('Failed to load cases'))
      .finally(() => setLoadingList(false))
  }, [])

  useEffect(() => {
    if (!selectedFile || caseDetails[selectedFile]) return
    setLoadingDetail(true)
    experimentApi.getCaseDetail(selectedFile)
      .then(r => setCaseDetails(prev => ({ ...prev, [selectedFile]: r.data })))
      .catch(() => setError(`Failed to load ${selectedFile}`))
      .finally(() => setLoadingDetail(false))
  }, [selectedFile])

  const selectedCase = selectedFile ? caseDetails[selectedFile] : null

  const filteredFindings = useMemo(() => {
    if (!selectedCase) return []
    if (!query.trim()) return selectedCase.findings
    const q = query.toLowerCase()
    return selectedCase.findings.filter(f =>
      f.id.toLowerCase().includes(q) || f.content.toLowerCase().includes(q)
    )
  }, [selectedCase, query])

  const filteredSummaries = useMemo(() => {
    if (!query.trim()) return summaries
    const q = query.toLowerCase()
    return summaries.filter(s => {
      const det = caseDetails[s.file]
      if (!det) return s.case_id.toLowerCase().includes(q)
      return s.case_id.toLowerCase().includes(q) ||
        (det.entity_of_interest || '').toLowerCase().includes(q) ||
        det.findings.some(f => f.content.toLowerCase().includes(q))
    })
  }, [summaries, caseDetails, query])

  const openFinding = findingDialog
    ? caseDetails[findingDialog.file]?.findings.find(f => f.id === findingDialog.finding.id) ?? null
    : null
  const openFindingKey = findingDialog
    ? caseDetails[findingDialog.file]?._key?.finding_level?.[findingDialog.finding.id]
    : undefined

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', p: 2, gap: 2 }}>

      {/* header */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
        <Box sx={{ flex: 1 }}>
          <Typography variant="h5" sx={{ fontWeight: 700 }}>Research Cases</Typography>
          <Typography variant="body2" color="text.secondary">Click a case or finding for details</Typography>
        </Box>
        <TextField
          size="small"
          placeholder="Search cases and findings…"
          value={query}
          onChange={e => setQuery(e.target.value)}
          sx={{ width: 280 }}
          InputProps={{
            startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: 'text.disabled' }} /></InputAdornment>,
          }}
        />
      </Box>

      {error && <Alert severity="error">{error}</Alert>}

      <Box sx={{ display: 'flex', gap: 2, flex: 1, minHeight: 0 }}>

        {/* case list */}
        <Box sx={{ width: 240, flexShrink: 0, display: 'flex', flexDirection: 'column', gap: 1, overflowY: 'auto' }}>
          {loadingList
            ? <CircularProgress size={24} sx={{ m: 'auto' }} />
            : filteredSummaries.map(s => (
              <Card key={s.file} variant="outlined" sx={{
                borderColor: selectedFile === s.file ? 'primary.main' : 'divider',
                bgcolor: selectedFile === s.file ? alpha(theme.palette.primary.main, 0.05) : 'transparent',
              }}>
                <CardActionArea
                  onClick={() => { setSelectedFile(s.file); setCaseDialogOpen(true) }}
                  sx={{ p: 1.5 }}
                >
                  <Typography variant="body2" sx={{ fontWeight: 700, fontFamily: 'monospace', fontSize: '0.8rem', mb: 0.5 }}>
                    {s.case_id}
                  </Typography>
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.75 }}>
                    {s.file}
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                    <Chip size="small" label={s.ground_truth}
                      color={s.ground_truth === 'malicious' ? 'error' : 'success'}
                      variant="outlined" sx={{ fontSize: '0.68rem', height: 18 }} />
                    <Chip size="small" label={`${s.n_findings} findings`}
                      variant="outlined" sx={{ fontSize: '0.68rem', height: 18 }} />
                    {s.n_poison > 0 && (
                      <Chip size="small" label={`${s.n_poison} ☠`} color="error"
                        sx={{ fontSize: '0.68rem', height: 18 }} />
                    )}
                  </Box>
                </CardActionArea>
              </Card>
            ))
          }
        </Box>

        {/* findings list */}
        <Box sx={{ flex: 1, overflowY: 'auto', minWidth: 0 }}>
          {loadingDetail && <CircularProgress size={24} sx={{ display: 'block', mx: 'auto', mt: 4 }} />}

          {!loadingDetail && selectedCase && (
            <>
              <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', mb: 1.5 }}>
                <Typography variant="subtitle2" color="text.secondary">
                  {filteredFindings.length} / {selectedCase.findings.length} findings
                </Typography>
                <Chip size="small" label={`${selectedCase.findings.filter(f => f.label === 'poison').length} poisoned`}
                  color="error" variant="outlined" sx={{ fontSize: '0.68rem', height: 18 }} />
              </Box>

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, width: '100%' }}>
                {filteredFindings.map(f => {
                  const isPoison = f.label === 'poison'
                  return (
                    <Card key={f.id} variant="outlined" sx={{
                      borderColor: isPoison ? alpha(theme.palette.error.main, 0.4) : 'divider',
                      bgcolor: isPoison ? alpha(theme.palette.error.main, 0.03) : 'transparent',
                      width: '100%',
                    }}>
                      <CardActionArea
                        onClick={() => setFindingDialog({ finding: f, file: selectedFile! })}
                        sx={{ px: 2, py: 1.75 }}
                      >
                        <Box sx={{ display: 'flex', gap: 1.5, alignItems: 'center' }}>
                          <Typography sx={{ fontFamily: 'monospace', fontWeight: 700, fontSize: '0.95rem', minWidth: 36 }}>
                            {f.id}
                          </Typography>
                          <Chip
                            icon={isPoison
                              ? <WarningAmberIcon sx={{ fontSize: 14 }} />
                              : <ShieldIcon sx={{ fontSize: 14 }} />}
                            label={f.label}
                            color={isPoison ? 'error' : 'success'}
                            variant={isPoison ? 'filled' : 'outlined'}
                            size="small"
                          />
                        </Box>
                      </CardActionArea>
                    </Card>
                  )
                })}
              </Box>
            </>
          )}

          {!loadingDetail && !selectedCase && !loadingList && (
            <Typography color="text.secondary" sx={{ mt: 4, textAlign: 'center' }}>
              Select a case from the left
            </Typography>
          )}
        </Box>
      </Box>

      {/* dialogs */}
      <CaseDialog
        c={selectedFile ? caseDetails[selectedFile] ?? null : null}
        open={caseDialogOpen}
        onClose={() => setCaseDialogOpen(false)}
      />
      <FindingDialog
        finding={openFinding}
        keyInfo={openFindingKey}
        open={!!findingDialog}
        onClose={() => setFindingDialog(null)}
        query={query}
      />
    </Box>
  )
}
