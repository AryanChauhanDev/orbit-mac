"""Read-only policy for EXISTING scheduled storage cleanup. No operators or filesystem actions."""
import os
import re
import stat
import unicodedata

_KEYS={"global":"AUTO_CLEAN","tier_a":"PERF_PLUS_AUTO_CLEAN","duplicates":"PERF_PLUS_DUP_CLEAN"}
_EMERGENCY=("ORBIT_EMERGENCY_DISABLE","PERF_PLUS_EMERGENCY_STOP")
_KNOWN=frozenset(_KEYS.values())|frozenset(_EMERGENCY)
_RANK={"off":0,"report":1,"apply":2}
_WORDS={"0":"off","off":"off","no":"off","false":"off","1":"apply","on":"apply","yes":"apply","true":"apply",
        "report":"report","read-only":"report","readonly":"report"}
_START=re.compile(r"\s*(?:export\s+)?([A-Z_0-9]+)\b")
_ASSIGN=re.compile(r"""\s*[A-Z0-9_]+\s*=\s*(?:(["'])([a-zA-Z0-9-]+)\1|([a-zA-Z0-9-]+))\s*(?:#.*)?""")
_LIMIT=131072


def _mode(value):
    if type(value) not in (str,bool,int):
        return None
    return _WORDS.get(str(value).strip().lower())


def preference_text(data):
    """Allow one initial BOM; controls inside a preference never grant authority."""
    text=data.decode("utf-8-sig")
    if any(ch not in "\r\n\t" and unicodedata.category(ch) in ("Cc","Cf") for ch in text):
        raise ValueError("unavailable preferences")
    return text


def _token(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_mtime_ns, s.st_ctime_ns, s.st_size)


def _read(path):
    """Absent is distinct from denied/nonregular/malformed. Always read current settings."""
    try:
        info=os.lstat(path)
    except FileNotFoundError:
        return {},None
    except OSError:
        return {},"unavailable"
    token=_token(info)
    if not stat.S_ISREG(info.st_mode) or info.st_size>_LIMIT:
        return {},"unavailable"
    try:
        fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            if _token(os.fstat(fd))!=token: return {},"unavailable"
            blocks=[]
            remaining=info.st_size+1
            while remaining:
                block=os.read(fd,min(16384,remaining))
                if not block: break
                blocks.append(block);remaining-=len(block)
            data=b"".join(blocks)
            if len(data)!=info.st_size or _token(os.fstat(fd))!=token or _token(os.lstat(path))!=token:
                return {},"unavailable"
        finally:
            os.close(fd)
        # A single leading UTF-8 BOM is valid in an edited preference file.
        # Embedded controls/format marks can hide an actual off assignment
        # from a line regexp. Unknown input never grants permission to clean.
        text=preference_text(data)
        opts={}
        for line in text.splitlines():
            lead=_START.match(line)
            if not lead or lead[1] not in _KNOWN: continue
            key=lead[1]; val=_ASSIGN.fullmatch(line)
            # A duplicate declaration is ambiguous, even if the generic
            # legacy parser would silently choose the last one.
            opts[key]=(_mode(val[2] or val[3]) if key not in opts and val else None)
    except (OSError,ValueError):
        return {},"unavailable"
    return opts,None


class Gate:
    """Re-read preferences on every admission, even on coarse timestamp filesystems."""
    def __init__(self,cfg=None,*,conf_path=None,runtime_path=None,env=None):
        from sys_optimizer import core
        self.cfg=cfg if isinstance(cfg,dict) else {}
        self.conf=core.CONF_FILE if conf_path is None else conf_path
        self.runtime=core.RUNTIME_CONF if runtime_path is None else runtime_path
        self.env=os.environ if env is None else env

    def snapshot(self):
        base,base_error=_read(self.conf)
        rt,rt_error=_read(self.runtime)
        prev=self.cfg.get("automatic_cleanup_policy")
        result={}
        for scope,key in _KEYS.items():
            relevant=("AUTO_CLEAN",) if scope=="global" else ("AUTO_CLEAN",key)
            choices=[]
            def add(mode,provenance):
                choices.append((mode or "off",provenance if mode else provenance+"_unverified"))
            if base_error: add(None,"base_file")
            if rt_error: add(None,"runtime_file")
            # Earlier clear cfg is a prerequisite, not a way to defeat a hot
            # emergency change in the operator's file/environment. In this
            # storage policy only, an emergency on or unknown always means off.
            for field in _EMERGENCY:
                for label, opts, normalized in (("base",base,True),("environment",self.env,False),("cycle",self.cfg,False)):
                    if field not in opts:
                        continue
                    mode=opts[field] if normalized else _mode(opts[field])
                    if mode != "off":
                        add("off" if mode=="apply" else None,label+":"+field)
            for field in relevant:
                if field in base: add(base[field],"base:"+field)
                # Governor runtime only owns AUTO_CLEAN, not the per-module controls.
                if field=="AUTO_CLEAN" and field in rt: add(rt[field],"runtime:"+field)
                if field in self.env: add(_mode(self.env[field]),"environment:"+field)
                if field in self.cfg:
                    supplied=_mode(self.cfg[field])
                    origscope=next(x for x,k in _KEYS.items() if k==field)
                    obs=prev.get(origscope) if isinstance(prev,dict) else None
                    # Generic integer AUTO_CLEAN=0 represents both off and
                    # report. Preserve the loader's explicit report provenance.
                    if field=="AUTO_CLEAN" and supplied=="off" and isinstance(obs,dict) and obs.get("mode")=="report":
                        supplied="report"
                    if not isinstance(obs,dict) or supplied != obs.get("mode"):
                        add(supplied,"cycle:"+field)
            if isinstance(prev,dict) and scope in prev:
                prior=prev[scope]
                if isinstance(prior,dict) and prior.get("mode") in _RANK:
                    if prior["mode"]!="apply":
                        add(prior["mode"],"cycle_snapshot:"+scope)
                else: add(None,"cycle_snapshot:"+scope)
            winner=min((m for m,_ in choices),key=_RANK.get) if choices else "apply"
            sources=[s for m,s in choices if m==winner] or ["built_in_default"]
            result[scope]={"mode":winner,"sources":sources}
        return result

    def admission(self,scope,policy=None):
        """Configuration is not current hard-safety permission. No OS commands here."""
        configured = self.snapshot()[scope] if policy is None else policy
        if configured["mode"] == "off":
            return configured
        from sys_optimizer import core
        try:
            block = core.destructive_blocked_reason(self.cfg, require_explicit_flags=True)
        except Exception:
            block = "safety_unverified"
        if block is not None:
            return {"mode":"off","sources":["existing_safety_gate"],"safety_gate":block,
                    "configured_mode":configured["mode"],"configured_sources":configured["sources"]}
        return configured

    def describe_scheduled(self, pause, observed_epoch):
        """Read-only, once-per-report view. It is never an admission token."""
        from sys_optimizer import core
        try:
            configured = self.snapshot()
        except Exception:
            configured = {scope:{"mode":"off","sources":["configuration_unverified"]} for scope in _KEYS}
        try:
            hard = core.destructive_blocked_reason(self.cfg, require_explicit_flags=True)
            if hard is not None and (not isinstance(hard, str) or not hard):
                hard = "safety_unverified"
        except Exception:
            hard = "safety_unverified"

        if not isinstance(pause, dict) or type(pause.get("paused")) is not bool:
            scheduler = "safety_unverified:scheduler_state"
        elif pause["paused"]:
            reason = pause.get("reason")
            scheduler = reason if isinstance(reason, str) and reason else "scheduler_paused"
        else:
            scheduler = None
        # Every scope sees these same two observations, including a journal
        # pause which need not have a corresponding safe-mode file. Neither
        # preference eligibility nor a clear gate proves a cleanup took place.
        result = {}
        for scope, item in configured.items():
            mode, sources = item["mode"], list(item["sources"])
            uncertain = any(source.endswith("_unverified") for source in sources)
            blocked_by = (["existing_safety_gate"] if hard else []) + (["scheduler_pause"] if scheduler else [])
            result[scope] = {
                "mode": "off" if blocked_by else mode,
                "sources": blocked_by or sources,
                "configured_mode": None if uncertain else mode,
                "configured_sources": sources,
                "safety_gate": hard,
                "scheduler_pause": scheduler,
                "observed_epoch": observed_epoch,
                "scope": "policy_at_scheduled_check_not_action",
            }
        return result

    def mode(self,scope):
        return self.snapshot()[scope]["mode"]

# A per-operation guard is used only when an existing automatic entry is active.
# Manual, approval and restore paths do not inherit new authority or weaker checks.
from contextvars import ContextVar
from contextlib import contextmanager

_CURRENT=ContextVar("orbit_automatic_storage_policy",default=None)

@contextmanager
def automatic(gate,scope):
    token=_CURRENT.set((gate,scope))
    try:
        yield
    finally:
        _CURRENT.reset(token)

def mutation_allowed():
    value=_CURRENT.get()
    return value is None or value[0].admission(value[1])["mode"]=="apply"
