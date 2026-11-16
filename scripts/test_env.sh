# Load test variables into the current terminal. Usage: source scripts/test_env.sh
TOKEN=$(grep '^INGEST_TOKEN=' .env | cut -d= -f2)
export PGPASSWORD=$(grep '^POSTGRES_PASSWORD=' .env | cut -d= -f2)
BODY='{"timestamp":"2026-11-07T22:00:00+05:30","source":"auth_log","host":"pd-LOQ-15ARP9","event_type":"ssh_login","outcome":"failure","raw":{}}'
echo "TOKEN length: ${#TOKEN} (should be 64)"
