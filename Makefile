.PHONY: start
start:
	docker compose up --build -d

.PHONY: stop
stop:
	docker compose down -v

.PHONY: restart
restart:
	docker compose restart

.PHONY: clean
clean:
	rm -rf vol

.PHONY: reset
reset: stop clean

.PHONY: logs
logs:
	docker compose logs -f

.PHONY: test
test:
	python3 client/test_targets.py
	python3 server/app/test_neonsiege.py
