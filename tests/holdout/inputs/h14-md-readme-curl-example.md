# gardenstat

Small command line tool and HTTP API for reading community garden sensor data.

## Quick start

Install with `pip install gardenstat`, then check the service status:

```bash
curl -s https://api.gardenstat.example.com/v1/status
```

Fetch readings for a plot (replace `$TOKEN` with the token from your own dashboard):

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://api.gardenstat.example.com/v1/plots/12/readings?limit=10"
```

## Rate limits

60 requests per minute per token. Exceeding it returns HTTP 429.

## Contributing

Open an issue on the project tracker or email maintainers@gardenstat.example.com.
Licensed under MIT.
