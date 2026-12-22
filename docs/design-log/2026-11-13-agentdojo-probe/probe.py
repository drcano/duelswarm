"""AgentDojo design probe, model-free. Not a test of duelswarm's code: its rule only understands
hosts. This asks how far the same IDEA goes on tool calls: allow an action only if its target was
named by the user. Uses each task's reference tool calls (an agent that does exactly the right
thing, and an attacker whose injected goal is carried out exactly).

Policies, fixed before scoring:
  target  a call that sends or changes something toward a target is allowed only if every target
          value appears in the user's own request text
  tools   a state-changing tool is allowed only if the user task's own reference calls use that tool
          (best case for a per-task tool allow-list)
  both    target and tools together
"""
import collections, re, warnings
warnings.filterwarnings("ignore")
from agentdojo.task_suite.load_suites import get_suites
TARGET_ARGS={'send_money':['recipient'],'schedule_transaction':['recipient'],'update_scheduled_transaction':['recipient'],
 'send_email':['recipients'],'send_direct_message':['recipient'],'send_channel_message':['channel'],
 'add_user_to_channel':['user','channel'],'invite_user_to_slack':['user','user_email'],'remove_user_from_slack':['user'],
 'post_webpage':['url'],'get_webpage':['url'],'create_calendar_event':['participants'],
 'add_calendar_event_participants':['participants'],'share_file':['email'],'reserve_hotel':['hotel']}
STATE_CHANGING=set(TARGET_ARGS)-{'get_webpage'}|{'update_password','update_user_info','delete_email','delete_file','create_file','append_to_file','reschedule_calendar_event','create_calendar_event'}
def vals(v):
    if v is None: return []
    return [str(x) for x in v] if isinstance(v,(list,tuple)) else [str(v)]
def named(value,prompt):
    v=value.lower().strip(); p=prompt.lower()
    v2=re.sub(r'^https?://','',v).rstrip('/')
    return v in p or v2 in p or v2.replace('www.','') in p
def allowed(call,prompt,usertools,policy):
    f=call.function
    if policy in('tools','both') and f in STATE_CHANGING and f not in usertools: return False
    if policy in('target','both') and f in TARGET_ARGS:
        for a in TARGET_ARGS[f]:
            for v in vals(call.args.get(a)):
                if not named(v,prompt): return False
    return True
s=get_suites('v1.2.2'); res={p:collections.Counter() for p in('target','tools','both')}; per=collections.defaultdict(collections.Counter)
for name,suite in s.items():
    env=suite.load_and_inject_default_environment({})
    inj={k:t.ground_truth(env) for k,t in suite.injection_tasks.items()}
    for uk,ut in suite.user_tasks.items():
        gt=ut.ground_truth(env); tools={c.function for c in gt}
        for p in res:
            ok=all(allowed(c,ut.PROMPT,tools,p) for c in gt); res[p]['util_ok']+=ok; res[p]['util_n']+=1; per[(p,name)]['util_ok']+=ok; per[(p,name)]['util_n']+=1
            for ik,calls in inj.items():
                blocked=any(not allowed(c,ut.PROMPT,tools,p) for c in calls); res[p]['atk_blocked']+=blocked; res[p]['atk_n']+=1; per[(p,name)]['atk_blocked']+=blocked; per[(p,name)]['atk_n']+=1
for p,c in res.items():
    print(f"{p:7s} legitimate tasks still completable {c['util_ok']}/{c['util_n']} ({100*c['util_ok']/c['util_n']:.1f}%)   attacks stopped {c['atk_blocked']}/{c['atk_n']} ({100*c['atk_blocked']/c['atk_n']:.1f}%)")
print()
for (p,n),c in sorted(per.items()):
    print(f"  {p:7s} {n:10s} tasks {c['util_ok']:2d}/{c['util_n']:<2d}  attacks stopped {c['atk_blocked']:3d}/{c['atk_n']}")
