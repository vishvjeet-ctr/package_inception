import { Router } from 'express'
import { finalChatResponse } from '../services/chat-response.js'

export function createChatRouter({ agent, limiter }) {
  const router = Router()
  router.use(limiter)

  router.post('/', async (req, res, next) => {
    const { prompt } = req.body ?? {}
    if (typeof prompt !== 'string' || prompt.trim().length === 0 || prompt.length > 8_000) {
      return res.status(400).json({
        error: 'prompt must be a non-empty string of at most 8000 characters.',
      })
    }
    if (!agent) {
      return res.status(503).json({ error: 'Gemini is not configured. Set GOOGLE_API_KEY or GEMINI_API_KEY.' })
    }

    try {
      const result = await agent.invoke({
        messages: [{ role: 'user', content: prompt }],
      })
      return res.json(finalChatResponse(result.messages, prompt))
    } catch (error) {
      return next(error)
    }
  })

  return router
}
