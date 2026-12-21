module.exports = function (app) {
  app.all('/legacy/*rest', (req, res) => res.redirect('/'))
}
