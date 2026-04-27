import { useState, useRef, useEffect } from 'react'
import { Streamdown } from 'streamdown'
import { code } from '@streamdown/code'
import { POST_AGENT_QUERY_API } from '@/utils/constants'

interface ChatProps {
  jobId: string
}

interface Message {
  role: 'user' | 'ai'
  text: string
}

export function Chat({ jobId }: ChatProps) {
  const [messages, setMessages] = useState<Message[]>([])
  const [isStreaming, setIsStreaming] = useState(false)

  const msgsRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (msgsRef.current) {
      msgsRef.current.scrollTop = msgsRef.current.scrollHeight
    }
  }, [messages])

  async function sendChat(): Promise<void> {
    const inp = inputRef.current
    if (!inp) {
      return
    }

    const q = inp.value.trim()
    if (!q) {
      return
    }

    setMessages((prev) => [...prev, { role: 'user', text: q }])
    inp.value = ''
    inp.disabled = true
    setIsStreaming(true)
    setMessages((prev) => [...prev, { role: 'ai', text: '' }])

    try {
      const response = await fetch(POST_AGENT_QUERY_API, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: q, job_id: jobId }),
      })

      if (!response.body) {
        setMessages((prev) => {
          const next = [...prev]
          next[next.length - 1] = { role: 'ai', text: 'No response' }
          return next
        })
        return
      }

      const reader = response.body.getReader()
      const decoder = new TextDecoder()
      let text = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) {
          break
        }
        text += decoder.decode(value, { stream: true })
        setMessages((prev) => {
          const next = [...prev]
          next[next.length - 1] = { role: 'ai', text }
          return next
        })
      }

      if (!text) {
        setMessages((prev) => {
          const next = [...prev]
          next[next.length - 1] = { role: 'ai', text: 'No response' }
          return next
        })
      }
    } catch (e) {
      setMessages((prev) => {
        const next = [...prev]
        next[next.length - 1] = { role: 'ai', text: `Error: ${(e as Error).message}` }
        return next
      })
    } finally {
      setIsStreaming(false)
      inp.disabled = false
      inp.focus()
    }
  }

  return (
    <>
      <div className="flex flex-col gap-2.5" ref={msgsRef}>
        <div className="bg-surface2 border-border rounded-md border px-3.25 py-2.25 font-mono text-[0.81em] leading-[1.6]">
          Ask me anything about this IoT security compliance audit.
        </div>
        {messages.map((msg, i) =>
          msg.role === 'user' ? (
            <div
              key={i}
              className="border-accent/15 bg-accent/8 text-accent rounded-md border px-3.25 py-2.25 font-mono text-[0.81em] leading-[1.6]"
            >
              {msg.text}
            </div>
          ) : (
            <div key={i} className="group relative my-2">
              <div className="from-accent to-accent2 absolute -inset-1 rounded-lg bg-linear-to-r opacity-25 blur transition duration-1000 group-hover:opacity-100 group-hover:duration-200" />
              <div className="border-border bg-surface2 relative rounded-md border px-3.25 py-2.25 leading-[1.6]">
                {msg.text ? (
                  <Streamdown
                    plugins={{ code }}
                    isAnimating={isStreaming && i === messages.length - 1}
                  >
                    {msg.text}
                  </Streamdown>
                ) : (
                  '▋'
                )}
              </div>
            </div>
          )
        )}
      </div>
      <div className="mt-2.75 flex gap-2">
        <input
          ref={inputRef}
          className="bg-bg border-border2 text-text focus:border-accent flex-1 rounded-md border px-2.75 py-2.25 font-mono text-[0.84em] outline-none"
          placeholder="Ask about this audit…"
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              sendChat()
            }
          }}
        />
        <button
          className="bg-accent text-bg cursor-pointer rounded-md border-none px-3.75 py-2.25 font-sans font-bold hover:opacity-80"
          onClick={sendChat}
        >
          SEND
        </button>
      </div>
    </>
  )
}
