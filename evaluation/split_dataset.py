import json
import random
from collections import defaultdict, Counter
from pathlib import Path
from .dataset_validator import load_dataset, validate_dataset

SEED = 42
RELATED_GROUPS = (
    ('LG018', 'LG030', 'LG040'),
    ('LG043', 'LG045'),
    ('PH002', 'PH033'),
)


def split_dataset(dataset, seed=SEED):
    errors = validate_dataset(dataset)
    if errors:
        raise ValueError('\n'.join(errors))
    rng = random.Random(seed)
    # Keep reviewed related samples in development.
    reserved = {i for group in RELATED_GROUPS for i in group}
    buckets = defaultdict(list)
    for sample in dataset:
        buckets[(sample['label'], sample['category'])].append(sample)
    development, holdout = [], []
    for key in sorted(buckets):
        samples = sorted(buckets[key], key=lambda s: s['id'])
        fixed = [s for s in samples if s['id'] in reserved]
        remaining = [s for s in samples if s['id'] not in reserved]
        if len(fixed) > 7:
            raise ValueError('Too many reserved samples in category')
        rng.shuffle(remaining)
        development.extend(fixed + remaining[:7-len(fixed)])
        holdout.extend(remaining[7-len(fixed):])
    for partition, count in ((development, 7), (holdout, 3)):
        errors = validate_dataset(partition, expected_per_category=count)
        if errors:
            raise ValueError('\n'.join(errors))
    dev_ids = {s['id'] for s in development}
    hold_ids = {s['id'] for s in holdout}
    if dev_ids & hold_ids or dev_ids | hold_ids != {s['id'] for s in dataset}:
        raise ValueError('Partition overlap or missing records')
    return development, holdout


def main():
    development, holdout = split_dataset(load_dataset())
    directory = Path(__file__).resolve().parent / 'datasets'
    for name, partition in [('development', development), ('holdout', holdout)]:
        path = directory / (name + '.json')
        path.write_text(json.dumps(partition, indent=4, ensure_ascii=False) + '\n', encoding='utf-8')
        print(f'{name}: {len(partition)} samples')
        print('Labels:', dict(Counter(s['label'] for s in partition)))
    print('ID overlap: 0')
    print('Reviewed related groups kept in development')
    print('DATASET SPLIT PASSED')


if __name__ == '__main__':
    main()
