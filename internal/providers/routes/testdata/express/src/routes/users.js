const { Router } = require('express')
const router = Router()

router.get('/', list)
router.post('/', create)
router.get(['/:id', '/by-name/:name'], show)

function list() {}
function create() {}
function show() {}

module.exports = router
