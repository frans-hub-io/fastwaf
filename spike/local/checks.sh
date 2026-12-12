code() { curl -sS --max-time 30 -o /dev/null -w '%{http_code}' "$@" || echo failed; }

checks() {
  local name=$1 url=$2
  local h=(-H "Host: ${3:-localhost}")
  echo "== $name $url"
  echo "GET / -> $(code "${h[@]}" "$url/")"
  echo "GET /attack -> $(code "${h[@]}" "$url/attack")"
  echo "GET /attack body: $(curl -s --max-time 10 "${h[@]}" "$url/attack")"
  echo "GET /attack content-type: $(curl -s --max-time 10 -o /dev/null -w '%{content_type}' "${h[@]}" "$url/attack")"
  echo "POST sqli body -> $(code "${h[@]}" -X POST -H 'content-type: application/json' --data "{\"q\":\"1' or 1=1\"}" "$url/")"
  echo "POST 64KiB clean -> $(code "${h[@]}" -X POST -H 'content-type: application/json' --data-binary @"$p64" "$url/")"
  echo "POST 900KB clean -> $(code "${h[@]}" -X POST -H 'content-type: text/plain' --data-binary @"$big" "$url/")"
  echo "POST 900KB with attack at the end -> $(code "${h[@]}" -X POST -H 'content-type: text/plain' --data-binary @"$bigatk" "$url/")"
  echo "POST 2MiB clean -> $(code "${h[@]}" -X POST -H 'content-type: text/plain' --data-binary @"$huge" "$url/")"
  echo "POST 2MiB chunked clean -> $(code "${h[@]}" -X POST -H 'content-type: text/plain' -H 'transfer-encoding: chunked' --data-binary @"$huge" "$url/")"
  echo "spoofed x-envoy-original-path GET /attack -> $(code "${h[@]}" -H 'x-envoy-original-path: /ok' "$url/attack")"
  echo "spoofed x-forwarded-uri GET /attack -> $(code "${h[@]}" -H 'x-forwarded-uri: /ok' "$url/attack")"
  echo "encoded path GET /%61ttack -> $(code "${h[@]}" "$url/%61ttack")"
  echo "double slash GET //attack -> $(code "${h[@]}" "$url//attack")"
}
