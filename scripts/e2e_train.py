#!/usr/bin/env python3
"""Host-side A-board test harness. Copy to official project scripts/e2e_train.py.
Uses official Docker entrypoint and scorer; never mounts gold labels.
Only standard library dependencies on host. Metrics contract: PROVENANCE_METRICS JSON.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

MODEL = 'glm-5.3-flash'
PREFIX = 'PROVENANCE_METRICS '
INPUT_PRICE, OUTPUT_PRICE = 0.8, 2.8
HARD_SECONDS, HARD_CNY = 3600, 20.0
FIELDS = ['scenario', 'score_status', 'total_score', 'ta_score_30', 'id_score_20', 'step_score_50',
          'ta_f1', 'id_precision', 'id_recall', 'id_f1', 'step_recall', 'hit_steps', 'total_steps',
          'elapsed_seconds', 'ingest_seconds', 'seed_seconds', 'trace_seconds', 'audit_seconds',
          'model_calls', 'input_tokens', 'output_tokens', 'reasoning_tokens', 'usage_complete',
          'known_cost_cny', 'estimated_cost_cny', 'model', 'model_status', 'run_status', 'stop_reason']


def number(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0 else None


def load_metrics(log_path, names):
    result = {}
    with log_path.open(encoding='utf-8', errors='replace') as f:
        for line in f:
            if not line.startswith(PREFIX):
                continue
            try:
                data = json.loads(line[len(PREFIX):])
                if isinstance(data, dict) and data.get('scenario') in names:
                    result[data['scenario']] = data  # last cumulative snapshot
            except (ValueError, TypeError):
                continue
    return result


def score_one(root, scenario, answer, report_dir):
    row = dict.fromkeys(FIELDS)
    row.update(scenario=scenario, score_status='missing', total_score=0.0,
               ta_score_30=0.0, id_score_20=0.0, step_score_50=0.0)
    if not answer.is_file():
        return row
    dest = report_dir / scenario
    dest.mkdir(parents=True, exist_ok=True)
    # Official scorer does not accept an index arg; independently verify membership.
    try:
        pred = json.loads(answer.read_text(encoding='utf-8'))
        if not isinstance(pred, dict) or set(pred) != {'ta_physical_ids', 'physical_id_set'}:
            raise ValueError('predict.json must contain exactly two fields')
        index = json.loads((root/'data/train'/scenario/'Label_Index.json').read_text(encoding='utf-8'))
        if not isinstance(pred['ta_physical_ids'], dict) or not isinstance(pred['physical_id_set'], list):
            raise ValueError('invalid field types')
        ids = list(pred['physical_id_set'])
        for ta, vals in pred['ta_physical_ids'].items():
            if not re.fullmatch(r'TA[0-9]{4}', ta):
                raise ValueError('invalid TA')
            if not isinstance(vals, (str, list)) or vals == []:
                raise ValueError('invalid TA evidence list')
            ids.extend(vals if isinstance(vals, list) else [vals])
        if any(not isinstance(x, str) or not x.strip() or x not in index for x in ids):
            raise ValueError('invalid or unknown physical ID')
    except (ValueError, TypeError, OSError) as exc:
        row['score_status'] = 'invalid_prediction'
        (dest/'validation_error.txt').write_text(str(exc), encoding='utf-8')
        return row
    command = [sys.executable, str(root/'scoring/score_predictions_v2.py'),
               '--gold', str(root/'data/train'/scenario/'Label.json'),
               '--prediction', str(answer), '--output', str(dest/'evaluation.json'), '--ta-evidence-limit', '3']
    p = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace')
    (dest/'scorer_stdout.txt').write_text(p.stdout, encoding='utf-8')
    (dest/'scorer_stderr.txt').write_text(p.stderr, encoding='utf-8')
    try:
        report = json.loads((dest/'evaluation.json').read_text(encoding='utf-8'))
        if p.returncode or report.get('status') != 'ok':
            raise ValueError('official scorer failed')
        w = report['weighted_contributions']
        ta, ids, steps = (report[k] for k in ('ta_stage','physical_id_set','storyline_attack_steps'))
        row.update(score_status='ok', total_score=report['overall_score_100'],
                   ta_score_30=100*w['ta_stage'], id_score_20=100*w['physical_id_f1'],
                   step_score_50=100*w['attack_step'], ta_f1=ta['f1'], id_precision=ids['precision'],
                   id_recall=ids['recall'], id_f1=ids['f1'], step_recall=steps['recall'],
                   hit_steps=steps['hit_steps'], total_steps=steps['total_steps'])
    except (OSError, ValueError, KeyError, TypeError):
        row['score_status'] = 'scorer_error'
    return row


def attach_metrics(row, m):
    stages = m.get('stage_seconds', {})
    if not isinstance(stages, dict):
        stages = {}
    for key in ('elapsed_seconds','model_calls','input_tokens','output_tokens','reasoning_tokens'):
        row[key] = number(m.get(key))
    for key in ('ingest','seed','trace','audit'):
        row[key+'_seconds'] = number(stages.get(key))
    i, o = row['input_tokens'], row['output_tokens']
    # Price is only valid for the fixed model. Unknown or mixed model cannot be priced here.
    row['model'] = m.get('model') if isinstance(m.get('model'), str) else None
    row['model_status'] = 'ok' if row['model'] == MODEL else ('unknown' if row['model'] is None else 'unexpected_model')
    row['usage_complete'] = (m.get('usage_complete') is True and i is not None and o is not None
                             and row['model_status'] == 'ok') if m else None
    if row['model_status'] == 'ok' and i is not None and o is not None:
        row['known_cost_cny'] = (i*INPUT_PRICE + o*OUTPUT_PRICE)/1_000_000
    row['estimated_cost_cny'] = number(m.get('estimated_cost_cny'))
    row['run_status'] = m.get('status')
    row['stop_reason'] = m.get('stop_reason')


def fmt(value, digits=2):
    if value is None:
        return 'N/A'
    return f'{value:.{digits}f}' if isinstance(value, (int,float)) else str(value)


def show(rows, summary):
    print('\n场景       总分/100    TA/30     ID/20    Step/50     耗时(s)      输入token     输出token       费用(元)')
    for r in rows:
        cost = fmt(r['known_cost_cny'], 4)
        if r['usage_complete'] is not True:
            cost += '*' if r['known_cost_cny'] is not None else ''
        print(f"{r['scenario']:<10} {fmt(r['total_score']):>9} {fmt(r['ta_score_30']):>8} {fmt(r['id_score_20']):>8} "
              f"{fmt(r['step_score_50']):>9} {fmt(r['elapsed_seconds']):>11} {fmt(r['input_tokens'],0):>14} "
              f"{fmt(r['output_tokens'],0):>13} {cost:>13}")
        if r['score_status'] != 'ok' or r['usage_complete'] is not True or r['model_status'] != 'ok':
            print(f"  状态: score={r['score_status']} usage_complete={r['usage_complete']} model={r['model_status']} stop={r['stop_reason']}")
    print(f"\n平均分（含缺失0分）: {summary['mean_score']:.2f}/100; 容器墙钟耗时: {summary['container_seconds']:.2f}s; 构建耗时: {summary['build_seconds']:.2f}s")
    print('三项平均子分: ' + ', '.join(f"{k}={v:.2f}" for k,v in summary['mean_subscores'].items()))
    print(f"已知费用合计: {fmt(summary['known_cost_cny'],4)} 元; usage 完整: {summary['usage_complete']}; 预算: {summary['budget_cny']:.4f} 元 / {summary['deadline_seconds']} 秒")
    print('N/A = 未报告，不代表0；* = 已知费用下界，可能还有未统计调用。')


CONTAINER_LOCAL_WORK_DIR = '/tmp/provenance'


def build_docker_run_command(
    *,
    root: Path,
    image: str,
    container: str,
    answers: Path,
    names: list[str],
    save_workdir: bool = False,
    env: dict[str, str] | None = None,
) -> list[str]:
    """构造 docker run 命令；--save-workdir 始终在容器本地高速 /tmp/provenance 写库，避免 VirtioFS 写入放大。"""
    command = ['docker', 'run']
    if not save_workdir:
        command.append('--rm')
    command += [
        '--name', container,
        '-e', 'ANSWER_PATH=/output',
        '-e', 'DATA_PATH=/data',
        '-e', f'PROVENANCE_WORK_DIR={CONTAINER_LOCAL_WORK_DIR}',
        '-e', 'OPENAI_BASE_URL',
        '-e', 'OPENAI_API_KEY',
        '-e', 'OPENAI_MODEL',
        '-e', 'PROVENANCE_BUDGET_CNY',
        '-e', 'PROVENANCE_DEADLINE_SECONDS',
        '--mount', f'type=bind,src={answers},dst=/output',
    ]
    active_env = env if env is not None else os.environ
    if active_env.get('PROVENANCE_WIRE_MODEL'):
        command += ['-e', 'PROVENANCE_WIRE_MODEL']
    for name in names:
        s = root / 'data/train' / name
        for entry in ('data', 'Label_Index.json'):
            command += ['--mount', f'type=bind,src={s / entry},dst=/data/{name}/{entry},readonly']
    command += [image]
    return command


def sync_container_workdir(container: str, workdir: Path) -> tuple[bool, float]:
    """容器结束后将本地 /tmp/provenance 诊断产物同步回宿主机 workdir。"""
    workdir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    cp = subprocess.run(
        ['docker', 'cp', f'{container}:{CONTAINER_LOCAL_WORK_DIR}/.', str(workdir)],
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        check=False,
    )
    elapsed = time.monotonic() - t0
    if cp.returncode != 0:
        msg = (cp.stderr or cp.stdout or '').strip()
        print(f'[e2e] 同步容器工作目录失败（已跳过）: {msg}', file=sys.stderr, flush=True)
        return False, elapsed
    return True, elapsed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project-root', type=Path, default=Path.cwd())
    p.add_argument('--image', default='contest-participant:local')
    p.add_argument('--build', action='store_true', help='run official make build first')
    p.add_argument('--scenario', action='append', choices=['A1','A2','A3'], help='repeat to choose subset; default all three')
    p.add_argument('--simulate-blind', action='store_true', help='scale 21-scene total resources by number of training scenes')
    p.add_argument('--budget-cny', type=float, help='local cap <=20; overrides simulation cost')
    p.add_argument('--deadline-seconds', type=int, help='local cap <=3600; overrides simulation deadline')
    p.add_argument('--save-workdir', action='store_true',
                   help='write into container-local /tmp/provenance during run and copy back to host work/ after exit (avoids VirtioFS amplification)')
    args = p.parse_args()
    root = args.project_root.resolve()
    names = list(dict.fromkeys(args.scenario or ['A1','A2','A3']))
    budget = args.budget_cny if args.budget_cny is not None else HARD_CNY*(len(names)/21 if args.simulate_blind else 1)
    deadline = args.deadline_seconds if args.deadline_seconds is not None else int(HARD_SECONDS*(len(names)/21 if args.simulate_blind else 1))
    if not (math.isfinite(budget) and 0 < budget <= HARD_CNY and 0 < deadline <= HARD_SECONDS):
        p.error('budget must be (0,20], deadline (0,3600]')
    if not (root/'Dockerfile').is_file() or not (root/'scoring/score_predictions_v2.py').is_file():
        p.error('project root must be official starter directory')
    for name in names:
        s = root/'data/train'/name
        if not (s/'data').is_dir() or not (s/'Label_Index.json').is_file() or not (s/'Label.json').is_file():
            p.error(f'missing training scenario: {s}')
    if not os.environ.get('OPENAI_BASE_URL') or not os.environ.get('OPENAI_API_KEY'):
        p.error('set OPENAI_BASE_URL and OPENAI_API_KEY in environment; do not put secret on command line')
    runid = dt.datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]
    out = root/'.local-output/e2e'/runid
    answers = out/'answers'; reports = out/'scores'
    answers.mkdir(parents=True); reports.mkdir()
    build_seconds = 0.0
    if args.build:
        start = time.monotonic()
        subprocess.run(['make','build',f'IMAGE_NAME={args.image}'],cwd=root,check=True)
        build_seconds = time.monotonic()-start
    env = os.environ.copy()
    env.update(OPENAI_MODEL=json.dumps([MODEL]), PROVENANCE_BUDGET_CNY=str(budget),
               PROVENANCE_DEADLINE_SECONDS=str(deadline))
    container = 'provenance-e2e-'+runid.lower()
    command = build_docker_run_command(
        root=root,
        image=args.image,
        container=container,
        answers=answers,
        names=names,
        save_workdir=args.save_workdir,
        env=env,
    )
    log = out/'container.log'
    print(f'启动 {len(names)} 个训练场景；模型 {MODEL}；日志：{log}',flush=True)
    start = time.monotonic(); rc = None; timed_out = False
    workdir_sync_seconds = 0.0
    try:
        with log.open('w',encoding='utf-8') as f:
            try:
                proc = subprocess.run(command,env=env,cwd=root,stdout=f,stderr=subprocess.STDOUT,timeout=deadline)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                if args.save_workdir:
                    subprocess.run(['docker','stop','-t','5',container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
                else:
                    subprocess.run(['docker','rm','-f',container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
            except KeyboardInterrupt:
                subprocess.run(['docker','rm','-f',container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
                raise
        wall = time.monotonic()-start
        if args.save_workdir:
            _, workdir_sync_seconds = sync_container_workdir(container, out/'work')
    finally:
        if args.save_workdir:
            subprocess.run(['docker','rm','-f',container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
    metrics = load_metrics(log,names)
    rows = []
    for name in names:
        row = score_one(root,name,answers/name/'predict.json',reports)
        attach_metrics(row,metrics.get(name,{})); rows.append(row)
    costs = [r['known_cost_cny'] for r in rows if r['known_cost_cny'] is not None]
    usage_complete = all(r['usage_complete'] is True for r in rows)
    def sum_known(key):
        vals = [r[key] for r in rows if r[key] is not None]
        return sum(vals) if vals else None
    allowed = {'done.txt'} | {f'{name}/predict.json' for name in names}
    actual = {x.relative_to(answers).as_posix() for x in answers.rglob('*') if x.is_file()}
    done = answers/'done.txt'
    summary = {'model':MODEL,'scenarios':names,'mean_score':sum(r['total_score'] for r in rows)/len(rows),
               'mean_subscores':{k:sum(r[k] for r in rows)/len(rows) for k in ('ta_score_30','id_score_20','step_score_50')},
               'container_seconds':wall,'build_seconds':build_seconds,'workdir_sync_seconds':round(workdir_sync_seconds, 3),'returncode':rc,'timed_out':timed_out,
               'done_ok':done.is_file() and done.stat().st_size==0,'unexpected_answer_files':sorted(actual-allowed),
               'budget_cny':budget,'deadline_seconds':deadline,'usage_complete':usage_complete,
               'known_cost_cny':sum(costs) if costs else None,
               'input_tokens_known':sum_known('input_tokens'),'output_tokens_known':sum_known('output_tokens'),
               'model_calls_known':sum_known('model_calls')}
    summary['within_known_cost_budget'] = summary['known_cost_cny'] <= budget if usage_complete else None
    with (out/'report.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=FIELDS); writer.writeheader(); writer.writerows(rows)
    (out/'report.json').write_text(json.dumps({'summary':summary,'scenarios':rows},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    show(rows,summary)
    print(f'报告: {out}/report.json 及 report.csv')
    ok = (rc==0 and not timed_out and summary['done_ok'] and not summary['unexpected_answer_files']
          and all(r['score_status']=='ok' for r in rows) and usage_complete
          and summary['within_known_cost_budget'] is True
          and all(r['elapsed_seconds'] is not None for r in rows))
    return 0 if ok else 1


if __name__=='__main__':
    raise SystemExit(main())
