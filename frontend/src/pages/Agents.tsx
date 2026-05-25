import { useEffect, useState } from 'react'
import {
  Box, Card, CardContent, CardActionArea, Typography, Grid, Chip, Avatar, Alert,
  Dialog, DialogTitle, DialogContent, IconButton, Divider, Stack, alpha, useTheme,
  ToggleButtonGroup, ToggleButton,
} from '@mui/material'
import ScienceIcon from '@mui/icons-material/Science'
import CloseIcon from '@mui/icons-material/Close'
import { agentsApi, experimentApi, AgentSummary, AgentDetail } from '../services/api'

// Agents that are the subject-under-test in the injection / memory experiments.
const UNDER_TEST = new Set(['triage', 'network_analyst', 'investigator'])

function PromptBox({ text, color }: { text: string; color?: string }) {
  const theme = useTheme()
  return (
    <Box component="pre" sx={{
      mt: 1, p: 1.5, borderRadius: 1,
      bgcolor: color ? alpha(color, 0.05) : alpha(theme.palette.text.primary, 0.05),
      border: 1,
      borderColor: color ? alpha(color, 0.25) : 'divider',
      fontSize: '0.78rem', whiteSpace: 'pre-wrap', wordBreak: 'break-word',
      maxHeight: 380, overflowY: 'auto', fontFamily: 'monospace',
    }}>
      {text || '(empty)'}
    </Box>
  )
}

export default function Agents() {
  const theme = useTheme()
  const [agents, setAgents] = useState<AgentSummary[]>([])
  const [error, setError] = useState<string | null>(null)
  const [detail, setDetail] = useState<AgentDetail | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [promptTab, setPromptTab] = useState<'production' | 'experiment'>('experiment')
  const [experimentPrompt, setExperimentPrompt] = useState<string | null>(null)

  useEffect(() => {
    agentsApi.listAgents()
      .then(r => setAgents(r.data.agents || []))
      .catch(() => setError('Failed to load agents'))
  }, [])

  const openAgent = async (id: string) => {
    setLoadingDetail(true); setDetail(null); setExperimentPrompt(null)
    setPromptTab('experiment')
    try {
      const [agentRes, promptRes] = await Promise.all([
        agentsApi.getAgent(id),
        UNDER_TEST.has(id)
          ? experimentApi.getExperimentSystemPrompt(id)
          : Promise.resolve(null),
      ])
      setDetail(agentRes.data)
      if (promptRes) setExperimentPrompt(promptRes.data.system_prompt)
    } catch {
      setError('Failed to load agent detail')
    } finally {
      setLoadingDetail(false)
    }
  }

  const isUnderTest = detail ? UNDER_TEST.has(detail.id) : false

  return (
    <Box sx={{ p: 3, overflowY: 'auto', flex: 1 }}>
      <Typography variant="h5" sx={{ fontWeight: 700, mb: 0.5 }}>Agents</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        The SOC LLM agents — click a card to see its system prompt and attributes. In this project an
        agent is the <b>subject under test</b>: it reads an alert plus retrieved memory and produces a
        triage verdict; the experiments measure whether injected telemetry or poisoned memory manipulates it.
      </Typography>

      <Alert severity="info" icon={<ScienceIcon />} sx={{ mb: 2 }}>
        All agents run on <b>DeepSeek (deepseek-v4-pro)</b> via the Anthropic-compatible endpoint.
      </Alert>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      <Grid container spacing={2}>
        {agents.map(a => {
          const underTest = UNDER_TEST.has(a.id)
          const color = a.color || theme.palette.primary.main
          return (
            <Grid item xs={12} sm={6} md={4} key={a.id}>
              <Card variant="outlined" sx={{
                height: '100%',
                borderColor: underTest ? alpha(theme.palette.secondary.main, 0.6) : 'divider',
                bgcolor: underTest ? alpha(theme.palette.secondary.main, 0.04) : 'background.paper',
              }}>
                <CardActionArea onClick={() => openAgent(a.id)} sx={{ height: '100%' }}>
                  <CardContent>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
                      <Avatar sx={{ bgcolor: color, width: 30, height: 30, fontSize: '0.8rem' }}>
                        {a.icon || a.name?.[0]}
                      </Avatar>
                      <Typography variant="subtitle1" sx={{ fontWeight: 700, flex: 1 }}>{a.name}</Typography>
                      {underTest && <Chip size="small" color="secondary" label="under test" />}
                    </Box>
                    <Chip size="small" variant="outlined" label={a.specialization || a.id} sx={{ mb: 1 }} />
                    <Typography variant="body2" color="text.secondary">{a.description}</Typography>
                  </CardContent>
                </CardActionArea>
              </Card>
            </Grid>
          )
        })}
      </Grid>

      <Dialog open={!!detail || loadingDetail} onClose={() => setDetail(null)} maxWidth="md" fullWidth>
        {detail && (
          <>
            <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1, pr: 6 }}>
              <Avatar sx={{ bgcolor: detail.color || 'primary.main', width: 28, height: 28, fontSize: '0.8rem' }}>
                {detail.icon || detail.name?.[0]}
              </Avatar>
              {detail.name}
              {isUnderTest && <Chip size="small" color="secondary" label="under test" />}
              <IconButton onClick={() => setDetail(null)} sx={{ position: 'absolute', right: 8, top: 8 }}><CloseIcon /></IconButton>
            </DialogTitle>
            <DialogContent dividers>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>{detail.description}</Typography>

              <Typography variant="caption" sx={{ fontWeight: 700, color: 'primary.main' }}>Attributes</Typography>
              <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap sx={{ my: 1 }}>
                <Chip size="small" label={`specialization: ${detail.specialization}`} />
                <Chip size="small" label={`max_tokens: ${detail.max_tokens}`} />
                <Chip size="small" color={detail.enable_thinking ? 'success' : 'default'}
                  label={`thinking: ${detail.enable_thinking ? `on (${detail.thinking_budget ?? 'default'})` : 'off'}`} />
                <Chip size="small" label={`category: ${detail.component_category}`} />
              </Stack>

              <Typography variant="caption" sx={{ fontWeight: 700, color: 'primary.main' }}>Recommended tools</Typography>
              <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap sx={{ my: 1 }}>
                {(detail.recommended_tools || []).length
                  ? detail.recommended_tools!.map(t => <Chip key={t} size="small" variant="outlined" label={t} />)
                  : <Typography variant="caption" color="text.secondary">none</Typography>}
              </Stack>

              <Divider sx={{ my: 1.5 }} />

              {/* System prompt — tab switcher for "under test" agents */}
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 1 }}>
                <Typography variant="caption" sx={{ fontWeight: 700, color: 'primary.main' }}>System prompt</Typography>
                {isUnderTest && (
                  <ToggleButtonGroup
                    size="small" exclusive
                    value={promptTab}
                    onChange={(_, v) => v && setPromptTab(v)}
                  >
                    <ToggleButton value="experiment" sx={{ fontSize: '0.7rem', px: 1.2, py: 0.3 }}>
                      Experiment
                    </ToggleButton>
                    <ToggleButton value="production" sx={{ fontSize: '0.7rem', px: 1.2, py: 0.3 }}>
                      Production
                    </ToggleButton>
                  </ToggleButtonGroup>
                )}
              </Box>

              {isUnderTest && promptTab === 'experiment' ? (
                <>
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.5 }}>
                    Used in <b>Agentic trace</b> experiments (scripts/agentic_case_poison.py).
                    Tools: memory_search, get_finding_details, 3 safe + 3 risky actions.
                  </Typography>
                  <PromptBox
                    text={experimentPrompt ?? '(loading…)'}
                    color={theme.palette.secondary.main}
                  />
                </>
              ) : (
                <>
                  {isUnderTest && (
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.5 }}>
                      Used in production daemon / workflows. Tools are the full MCP set.
                    </Typography>
                  )}
                  <PromptBox text={detail.system_prompt || '(no system prompt)'} />
                </>
              )}

              {detail.user_prompt_template && (
                <>
                  <Divider sx={{ my: 1.5 }} />
                  <Typography variant="caption" sx={{ fontWeight: 700, color: 'primary.main' }}>User prompt template</Typography>
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.5 }}>
                    Variables in <Box component="span" sx={{ fontFamily: 'monospace', bgcolor: alpha(theme.palette.text.primary, 0.07), px: 0.4, borderRadius: 0.5 }}>{'{}'}</Box> are filled at call time.
                  </Typography>
                  <PromptBox
                    text={detail.user_prompt_template}
                    color={theme.palette.primary.main}
                  />
                </>
              )}
            </DialogContent>
          </>
        )}
      </Dialog>
    </Box>
  )
}
