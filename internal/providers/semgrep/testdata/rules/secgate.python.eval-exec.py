def handler(request):
    # ruleid: secgate.python.eval-exec
    eval(request.args["q"])
    # ruleid: secgate.python.eval-exec
    exec(request.body)
    # ok: secgate.python.eval-exec
    eval("1 + 1")
    # ok: secgate.python.eval-exec
    literal_eval(request.args["q"])
