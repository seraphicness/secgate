import express, { Request, Response } from 'express'

const router = express.Router()
router.delete('/users/:id', (req: Request, res: Response) => { res.end() })
export default router
