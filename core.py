import atexit
import copy
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing as mp
from pathlib import Path
import socket
import socketserver
import threading
import time


class LabError(Exception):
    pass


def rpc(peer, op, timeout=3, **data):
    try:
        with socket.create_connection(('127.0.0.1', peer), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall((json.dumps(dict(op=op, **data), ensure_ascii=False)+'\n').encode())
            with sock.makefile('rb') as stream:
                raw = stream.readline(1_000_001)
            if not raw.endswith(b'\n') or len(raw)>1_000_000:
                raise LabError('Gói TCP thiếu hoặc quá lớn.')
            response=json.loads(raw)
            if not response.get('ok'):
                raise LabError(response.get('error','RPC thất bại.'))
            return response.get('data')
    except (OSError, ValueError) as exc:
        raise LabError(f'Không liên lạc được port {peer}: {exc}') from exc


class Worker:
    def __init__(self, actor, peers, **kwargs):
        self.actor, self.peers = actor, peers
        self.lock=threading.RLock()
        self.events=deque(maxlen=180)
        self.event('START','Socket server sẵn sàng')

    def event(self, kind, message, **detail):
        with self.lock:
            self.events.append(dict(at=time.time(), actor=self.actor, kind=kind, message=message, detail=detail))
            print(f'[{self.actor}] {kind}: {message}',flush=True)

    def call(self, actor, op, **data):
        return rpc(self.peers[actor],op,**data)

    def state(self):
        return {}

    def background(self):
        pass

    def handle(self, op, data):
        raise LabError('Operation không được hỗ trợ: '+str(op))


def serve(port, worker_type, actor, peers, kwargs):
    worker=worker_type(actor,peers,**kwargs)
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(15)
            try:
                raw=self.rfile.readline(1_000_001)
                if len(raw)>1_000_000 or not raw.endswith(b'\n'):
                    raise LabError('Gói yêu cầu không hợp lệ.')
                req=json.loads(raw)
                if not isinstance(req,dict):raise LabError('Yêu cầu phải là object.')
                op=req.pop('op',None)
                if op=='PING':result={'actor':actor}
                elif op=='STATE':
                    with worker.lock:result=copy.deepcopy(dict(worker.state(),events=list(worker.events)))
                else:result=worker.handle(op,req)
                reply=dict(ok=True,data=result)
            except Exception as exc:
                reply=dict(ok=False,error=str(exc))
            try:self.wfile.write((json.dumps(reply,ensure_ascii=False)+'\n').encode())
            except OSError:pass
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address=True
        daemon_threads=True
    with Server(('127.0.0.1',port),Handler) as server:
        threading.Thread(target=worker.background,daemon=True).start()
        server.serve_forever(poll_interval=.15)


class Cluster:
    def __init__(self, worker_type, actors, kwargs=None):
        self.worker_type=worker_type
        self.actors=list(actors)
        self.kwargs=kwargs or {}
        self.processes={}
        self.peers={}
        reserved=[]
        try:
            for actor in actors:
                s=socket.socket();s.bind(('127.0.0.1',0));reserved.append(s)
                self.peers[actor]=s.getsockname()[1]
        finally:
            for s in reserved:s.close()
        atexit.register(self.close)

    def online(self, actor):
        p=self.processes.get(actor)
        return bool(p and p.is_alive())

    def start(self, actor):
        if self.online(actor):return
        p=mp.get_context('spawn').Process(target=serve,args=(self.peers[actor],self.worker_type,actor,self.peers,self.kwargs.get(actor,{})),daemon=True)
        p.start();self.processes[actor]=p
        until=time.monotonic()+30
        while time.monotonic()<until:
            if not p.is_alive():raise LabError(f'{actor} không khởi động được.')
            try:rpc(self.peers[actor],'PING',timeout=.3);return
            except LabError:time.sleep(.05)
        self.stop(actor)
        raise LabError(f'{actor} chưa sẵn sàng.')

    def start_all(self):
        for actor in self.actors:self.start(actor)

    def stop(self, actor):
        p=self.processes.get(actor)
        if p and p.is_alive():
            p.kill();p.join(3)

    def close(self):
        for actor in self.actors:self.stop(actor)

    def call(self, actor, op, **data):
        if actor not in self.peers or not self.online(actor):raise LabError(f'{actor} đang offline.')
        return rpc(self.peers[actor],op,**data)

    def states(self):
        def snapshot(actor):
            if self.online(actor):
                try:return actor,self.call(actor,'STATE')
                except LabError:pass
            return actor,None
        with ThreadPoolExecutor(max_workers=len(self.actors)) as pool:
            return dict(pool.map(snapshot,self.actors))


class Engine:
    def __init__(self):
        self.lock=threading.RLock()
        self.events=deque(maxlen=180)
        self.last={}
        self.links=[]
        self.cluster=None

    def event(self, kind, message, actor='CONTROL', **detail):
        self.events.append(dict(at=time.time(),actor=actor,kind=kind,message=message,detail=detail))

    def close(self):
        if self.cluster:self.cluster.close()

    def check_actor(self, value):
        if value not in self.cluster.actors:raise LabError('Node không hợp lệ.')
        return value

    def snapshot(self):
        states=self.cluster.states() if self.cluster else {}
        events=list(self.events)
        nodes=[]
        for actor, data in states.items():
            if data:
                events.extend(data.get('events',[]))
                detail={k:v for k,v in data.items() if k!='events'}
            else:detail={}
            nodes.append(dict(id=actor,label=actor,online=data is not None,detail=detail))
        return dict(nodes=nodes,events=sorted(events,key=lambda e:e['at'])[-180:],result=self.last,links=self.links)


def integer(data,key,default=None,low=0,high=1000):
    value=data.get(key,default)
    if type(value) is not int or not low<=value<=high:raise LabError(f'{key}: nhập số nguyên {low}–{high}.')
    return value
