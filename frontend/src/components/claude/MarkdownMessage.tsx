import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Box, Table, TableBody, TableCell, TableHead, TableRow, Typography, Link, useTheme, alpha } from '@mui/material'

/**
 * Renders assistant/agent message text as GitHub-flavored Markdown.
 *
 * Replaces the previous plain `<Typography pre-wrap>` rendering so tables,
 * lists, bold, headings, and code blocks display properly in the chat. GFM
 * (remark-gfm) is what makes pipe tables render — without it they show as
 * raw `| col | col |` text, which is what users were seeing.
 */
export default function MarkdownMessage({ children }: { children: string }) {
  const theme = useTheme()
  return (
    <Box
      sx={{
        '& p': { m: 0, mb: 1, fontSize: '0.875rem', lineHeight: 1.6 },
        '& p:last-child': { mb: 0 },
        '& ul, & ol': { m: 0, mb: 1, pl: 2.5, fontSize: '0.875rem' },
        '& li': { mb: 0.25 },
        '& h1, & h2, & h3, & h4': { mt: 1.5, mb: 0.75, fontWeight: 700, lineHeight: 1.3 },
        '& h1': { fontSize: '1.1rem' },
        '& h2': { fontSize: '1.0rem' },
        '& h3, & h4': { fontSize: '0.92rem' },
        '& code': {
          fontFamily: 'monospace',
          fontSize: '0.82em',
          bgcolor: alpha(theme.palette.text.primary, 0.08),
          px: 0.5,
          py: 0.1,
          borderRadius: 0.5,
        },
        '& pre': {
          m: 0,
          mb: 1,
          p: 1.25,
          borderRadius: 1,
          bgcolor: alpha(theme.palette.text.primary, 0.06),
          overflowX: 'auto',
        },
        '& pre code': { bgcolor: 'transparent', p: 0 },
        '& blockquote': {
          m: 0,
          mb: 1,
          pl: 1.5,
          borderLeft: 3,
          borderColor: 'divider',
          color: 'text.secondary',
        },
        '& a': { color: 'primary.main' },
      }}
    >
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          // Render GFM pipe tables as proper MUI tables with borders.
          table: ({ children }) => (
            <Box sx={{ overflowX: 'auto', mb: 1 }}>
              <Table size="small" sx={{ '& td, & th': { border: 1, borderColor: 'divider', px: 1, py: 0.5, fontSize: '0.8rem' } }}>
                {children}
              </Table>
            </Box>
          ),
          thead: ({ children }) => <TableHead>{children}</TableHead>,
          tbody: ({ children }) => <TableBody>{children}</TableBody>,
          tr: ({ children }) => <TableRow>{children}</TableRow>,
          th: ({ children }) => (
            <TableCell sx={{ fontWeight: 700, bgcolor: alpha(theme.palette.primary.main, 0.06) }}>{children}</TableCell>
          ),
          td: ({ children }) => <TableCell>{children}</TableCell>,
          a: ({ href, children }) => (
            <Link href={href} target="_blank" rel="noopener noreferrer">{children}</Link>
          ),
        }}
      >
        {children}
      </ReactMarkdown>
    </Box>
  )
}

/** Inline fallback for non-string content. */
export function PlainText({ children }: { children: string }) {
  return <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>{children}</Typography>
}
