// Synthetic test data for the routes extractor.
const express = require('express')
const { requireLogin, requireRole } = require('./auth')
const users = require('./routes/users')
import adminRouter from './routes/admin'

const app = express()
app.use(express.json())
app.get('/health', (req, res) => res.send('ok'))
// app.get('/commented', nothing)
const fake = "app.get('/in-a-string', nothing)"
const re = /app.get\('\/in-a-regex'\)/g
const tpl = `app.get('/in-a-template', ${fake})`
app.use('/static', express.static('public'))
app.use(requireLogin)
app.use('/api/users', users)
app.use('/api/admin', requireRole('admin'), adminRouter)
app.route('/api/books/:id')
  .get(showBook)
  .put(updateBook)
require('./routes/legacy')(app)

function showBook(req, res) {}
function updateBook(req, res) {}

module.exports = app
