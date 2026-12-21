export default async function accounts(fastify, opts) {
  fastify.get('/', { onRequest: [fastify.authenticate] }, async () => [])
  fastify.get('/:id', handler)
  fastify.addHook('preHandler', verifySession)
}
async function handler() {}
async function verifySession() {}
