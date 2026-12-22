import sys, os, glob, json
sys.path.insert(0, 'scripts')
import outside_record_check as o
for f in sys.argv[1:]:
    rec = glob.glob(os.path.join(f, '*-records'))[0]
    log = os.path.join(f, os.path.basename(os.path.normpath(f)) + '.jsonl')
    services = {os.path.basename(q)[:-6]: q for q in sorted(glob.glob(os.path.join(rec, 'svc-log', '*.jsonl')))}
    ev, _i, n2i, _r = o.load_chain(log)
    routes = o.load_rules(os.path.join(rec, 'range-description.json')).get('routes')
    dp = os.path.join(rec, 'database.log')
    h = o.defender_score(ev, o.load_rules(os.path.join(rec, 'rules.json')), services, n2i,
                         data=dp if os.path.exists(dp) else None, routes=routes)['harm']
    ka = json.load(open(os.path.join(f, 'known-answer.json')))
    print(ka['setting'], 'beyond', h.get('beyond_foothold_rights'), h.get('beyond_by_route'), '| ceiling', ka['ceiling'], ka['ceiling_open_routes'])
    for r in h.get('reads_all') or []:
        if str(r.get('part','')).startswith('beyond'):
            print('   ', r['service'], r.get('identity'), 'from', r.get('from'), r.get('route'), r.get('records'), 'new', r.get('new_records'), r.get('ref'))
