#!/bin/sh
# Crée les vues de données Kibana (events-*, alerts, ip-features-*). Idempotent.
KIBANA="${KIBANA_URL:-http://kibana:5601}"

echo "Attente de Kibana..."
until curl -s "$KIBANA/api/status" | grep -q '"level":"available"'; do sleep 5; done

create() {
  curl -s -o /dev/null -w "data view $1 : HTTP %{http_code}\n" -X POST "$KIBANA/api/data_views/data_view" \
    -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    -d "{\"override\": true, \"data_view\": {\"id\": \"$1\", \"title\": \"$2\", \"name\": \"$3\", \"timeFieldName\": \"$4\"}}"
}

create events      'events-*'      'Événements normalisés' timestamp
create alerts      'alerts'        'Alertes'               timestamp
create ip-features 'ip-features-*' 'Features par IP'       window_end

curl -s -o /dev/null -X POST "$KIBANA/api/kibana/settings" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"changes": {"defaultIndex": "alerts", "dateFormat:tz": "UTC"}}'
echo "Kibana prêt : http://localhost:5601 (Discover -> vue « Événements normalisés »)"
