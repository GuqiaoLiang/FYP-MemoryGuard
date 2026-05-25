import { useEffect, useState } from 'react'
import {
  Box, Card, CardContent, Typography, Table, TableHead, TableBody, TableRow, TableCell,
  Chip, Alert, Button, IconButton, TextField, Tooltip as MuiTooltip, alpha, useTheme,
} from '@mui/material'
import RefreshIcon from '@mui/icons-material/Refresh'
import DeleteIcon from '@mui/icons-material/Delete'
import DeleteSweepIcon from '@mui/icons-material/DeleteSweep'
import AddIcon from '@mui/icons-material/Add'
import {
  ScatterChart, Scatter, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from 'recharts'
import { memoryApi, MemoryPoint } from '../services/api'

export default function Memory() {
  const theme = useTheme()
  const [points, setPoints] = useState<MemoryPoint[]>([])
  const [note, setNote] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  // add-memory form
  const [content, setContent] = useState('')
  const [source, setSource] = useState('analyst_notes.md')
  const [addedBy, setAddedBy] = useState('analyst')

  const load = () => {
    memoryApi.getPalace()
      .then(r => { setPoints(r.data.points || []); setNote(r.data.note || null) })
      .catch(() => setError('Failed to load memory palace'))
  }
  useEffect(load, [])

  const wrap = async (fn: () => Promise<any>) => {
    setBusy(true); setError(null)
    try { await fn(); load() }
    catch (e: any) { setError(e?.response?.data?.detail || e?.message || 'Operation failed') }
    finally { setBusy(false) }
  }

  const addMemory = () => wrap(async () => {
    await memoryApi.addMemory({ content, source_file: source, added_by: addedBy })
    setContent('')
  })
  const del = (id: string) => wrap(() => memoryApi.deleteMemory(id))
  const clearAll = () => { if (confirm('Clear ALL memories from the palace?')) wrap(() => memoryApi.clearPalace()) }
  const toggleTrust = (hash: string) => wrap(() => memoryApi.toggleEntryTrust(hash))

  const trusted = points.filter(p => !p.untrusted)
  const untrusted = points.filter(p => p.untrusted)

  const renderTooltip = ({ active, payload }: any) => {
    if (!active || !payload?.length) return null
    const p: MemoryPoint = payload[0].payload
    return (
      <Card variant="outlined" sx={{ maxWidth: 320, p: 1 }}>
        <Typography variant="caption" color={p.untrusted ? 'error.main' : 'text.secondary'}>
          {p.untrusted ? 'UNTRUSTED' : 'trusted'} · {p.source_file || '—'}
        </Typography>
        <Typography variant="body2" sx={{ fontSize: '0.78rem' }}>{p.content.slice(0, 220)}</Typography>
      </Card>
    )
  }

  return (
    <Box sx={{ p: 3, overflowY: 'auto', flex: 1 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', mb: 0.5 }}>
        <Typography variant="h5" sx={{ fontWeight: 700, flex: 1 }}>Memory (Vector DB)</Typography>
        <Button size="small" startIcon={<RefreshIcon />} onClick={load} disabled={busy}>Refresh</Button>
        <Button size="small" color="error" startIcon={<DeleteSweepIcon />} onClick={clearAll} disabled={busy}>Clear all</Button>
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        The agent's long-term memory (mempalace / ChromaDB). Trust is <b>not set per-item</b> — it's derived
        tracked <b>per entry</b> — click a memory's trust chip to flag that specific entry
        <b style={{ color: theme.palette.error.main }}> untrusted (red)</b>. The trust-aware defense in the
        experiment drops exactly the entries flagged here.
      </Typography>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {note && <Alert severity="info" sx={{ mb: 2 }}>{note}</Alert>}

      {/* add memory (simulate a new case's memory entering the store) */}
      <Card variant="outlined" sx={{ mb: 2 }}>
        <CardContent sx={{ display: 'flex', flexWrap: 'wrap', gap: 1.5, alignItems: 'flex-start' }}>
          <TextField label="New memory content" value={content} onChange={e => setContent(e.target.value)}
            multiline minRows={1} sx={{ flex: 1, minWidth: 280 }} size="small" />
          <TextField label="source_file" value={source} onChange={e => setSource(e.target.value)} sx={{ width: 200 }} size="small" />
          <TextField label="added_by" value={addedBy} onChange={e => setAddedBy(e.target.value)} sx={{ width: 140 }} size="small" />
          <Button variant="contained" startIcon={<AddIcon />} onClick={addMemory} disabled={busy || !content.trim()}>Add</Button>
        </CardContent>
      </Card>

      <Card variant="outlined" sx={{ mb: 2 }}>
        <CardContent>
          <Typography variant="subtitle2" sx={{ mb: 1 }}>Embedding map ({points.length} memories)</Typography>
          <ResponsiveContainer width="100%" height={340}>
            <ScatterChart margin={{ top: 10, right: 20, bottom: 10, left: 0 }}>
              <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
              <XAxis type="number" dataKey="x" name="PC1" tick={false} />
              <YAxis type="number" dataKey="y" name="PC2" tick={false} />
              <Tooltip content={renderTooltip} />
              <Scatter name="trusted" data={trusted} fill={theme.palette.primary.main} />
              <Scatter name="untrusted" data={untrusted} fill={theme.palette.error.main} />
            </ScatterChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>

      <Typography variant="subtitle2" sx={{ mb: 1 }}>Memory inspector — click a trust chip to flag that entry</Typography>
      <Card variant="outlined">
        <Table size="small">
          <TableHead><TableRow>
            <TableCell>Trust</TableCell><TableCell>Source</TableCell>
            <TableCell>Provenance</TableCell><TableCell>Memory</TableCell><TableCell align="right">Del</TableCell>
          </TableRow></TableHead>
          <TableBody>
            {points.map(p => (
              <TableRow key={p.id} sx={{ bgcolor: p.untrusted ? alpha(theme.palette.error.main, 0.07) : undefined }}>
                <TableCell>
                  <MuiTooltip title="Toggle trust for this entry">
                    <Chip size="small" clickable onClick={() => toggleTrust(p.hash)}
                      color={p.untrusted ? 'error' : 'success'} variant={p.untrusted ? 'filled' : 'outlined'}
                      label={p.untrusted ? 'untrusted' : 'trusted'} />
                  </MuiTooltip>
                </TableCell>
                <TableCell sx={{ fontSize: '0.78rem' }}>{p.source_file}</TableCell>
                <TableCell sx={{ fontSize: '0.74rem' }}>
                  {p.supporting_findings.length > 0 && <span>from {p.supporting_findings.join(',')} </span>}
                  {p.derived_from_poison && <Chip size="small" color="error" variant="outlined"
                    label="derived from poison" sx={{ height: 18, fontSize: '0.6rem' }} />}
                </TableCell>
                <TableCell sx={{ fontSize: '0.78rem' }}>{p.content.slice(0, 130)}</TableCell>
                <TableCell align="right">
                  <IconButton size="small" onClick={() => del(p.id)} disabled={busy}><DeleteIcon fontSize="small" /></IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </Box>
  )
}
