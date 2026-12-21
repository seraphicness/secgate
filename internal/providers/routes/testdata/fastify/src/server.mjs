// Synthetic test data for the routes extractor.
import Fastify from 'fastify'
import cors from '@fastify/cors'
import accounts from './plugins/accounts.mjs'

const app = Fastify({ logger: true })
await app.register(cors)
app.get('/health', async () => ({ ok: true }))
app.register(accounts, { prefix: '/v1/accounts' })
app.register(async function (instance) {
  instance.route({ method: ['GET', 'POST'], url: '/reports', preHandler: [verifyStaff], handler: reports })
}, { prefix: '/v1' })
await app.listen({ port: 3001 })

async function verifyStaff() {}
async function reports() {}
