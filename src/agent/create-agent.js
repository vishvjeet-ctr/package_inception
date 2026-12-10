import { ChatGoogle } from '@langchain/google'
import { tool } from '@langchain/core/tools'
import { createAgent } from 'langchain'
import { z } from 'zod'
import { env } from '../config/env.js'
import { verifyPackage } from '../services/verification-worker-client.js'
import { systemPrompt } from './prompts.js'

export const verifyPackageTool = tool(
  async ({ packageName, version, ecosystem }) => JSON.stringify(
    await verifyPackage({ packageName, version, ecosystem }),
  ),
  {
    name: 'verify_package',
    description: 'Verify an npm or PyPI package against its official registry, OSV advisories, name-similarity signals, and GitHub repository metadata.',
    schema: z.object({
      packageName: z.string().min(1).max(214),
      version: z.string().min(1).max(128).default('latest'),
      ecosystem: z.enum(['npm', 'pypi']),
    }),
  },
)

export function createConfiguredAgent(apiKey = env.googleApiKey) {
  if (!apiKey) return null

  const model = new ChatGoogle({
    model: env.googleModel,
    apiKey,
  })

  return createAgent({
    model,
    tools: [verifyPackageTool],
    prompt: systemPrompt,
  })
}
