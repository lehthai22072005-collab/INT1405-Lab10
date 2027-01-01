"""HTTP backend and local web entry point for this lab."""
from pathlib import Path
import signal
import threading
from flask import Flask,jsonify,render_template,request
if __package__:
    from .core import LabError
    from .engine import Lab
else:
    from core import LabError
    from engine import Lab


def create_app(engine):
    root=Path(__file__).parent
    app=Flask(__name__,template_folder=str(root/'templates'),static_folder=str(root/'static'))
    app.config['MAX_CONTENT_LENGTH']=32*1024
    operation_lock=threading.Lock()
    app.engine=engine

    @app.get('/')
    def index():return render_template('index.html',config=engine.config)

    @app.get('/api/state')
    def state():
        with engine.lock:return jsonify(engine.snapshot())

    @app.post('/api/action')
    def action():
        if not request.is_json:return jsonify(error='Yêu cầu phải là JSON.'),400
        origin=request.headers.get('Origin')
        if origin and origin.rstrip('/')!=request.host_url.rstrip('/'):return jsonify(error='Nguồn yêu cầu không hợp lệ.'),403
        data=request.get_json(silent=True)
        if not isinstance(data,dict):return jsonify(error='Yêu cầu phải là object.'),400
        if not isinstance(data.get('action'),str):return jsonify(error='Thiếu tên thao tác.'),400
        if not operation_lock.acquire(False):return jsonify(error='Đang thực hiện thao tác khác.'),409
        try:
            with engine.lock:
                result=engine.action(data.get('action'),data)
                engine.last=result or {}
                return jsonify(ok=True,result=engine.last,state=engine.snapshot())
        except (LabError,ValueError,KeyError) as exc:
            with engine.lock:engine.event('ERROR',str(exc))
            return jsonify(ok=False,error=str(exc)),400
        finally:operation_lock.release()
    return app


def run(engine,port):
    def stop(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try:create_app(engine).run(host='127.0.0.1',port=port,threaded=True,use_reloader=False)
    finally:engine.close()


if __name__ == '__main__':
    run(Lab(), 5110)
