#!/bin/sh
# Rebuilds the evaluation outputs and checks the regression cases.
set -e
cd "$(dirname "$0")"
mkdir -p results
node experiments/convert_to_xacml3.js
node experiments/run_experiments.js            > results/run_log.txt
python3 oracle/xacml_oracle.py results         > results/oracle_log.txt
node experiments/random_stress.js 1000 20261124 > results/stress_log.txt
python3 oracle/xacml_oracle.py --stress results/stress >> results/oracle_log.txt
node experiments/worked_examples.js            > /dev/null
node experiments/b3_failure_analysis.js        > results/b3_log.txt
node experiments/check_certificates.js         > results/certificate_validation.json
node experiments/check_audience.js              > results/audience_validation.txt
sh ./run_supplement.sh "$@"
echo done
