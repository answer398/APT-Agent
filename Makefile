SHELL := /bin/sh

IMAGE_NAME ?= contest-participant:local
TARGET_PLATFORM ?=
PYTHON_BASE ?=

.PHONY: help check build train-run train-score train-test clean

help:
	@echo "make build                             构建当前平台镜像"
	@echo "make build TARGET_PLATFORM=linux/amd64 构建指定平台镜像"
	@echo "make train-test SCENARIO=<名称>        用一个公开训练场景运行镜像并评分"
	@echo "make clean                             删除本地输出"

check:
	@command -v docker >/dev/null
	@docker info >/dev/null
	@test -f Dockerfile
	@test -f submission_agent/runner.py

build: check
	@if [ -n "$(TARGET_PLATFORM)" ]; then \
		if [ -n "$(PYTHON_BASE)" ]; then docker build --platform "$(TARGET_PLATFORM)" --build-arg "PYTHON_BASE=$(PYTHON_BASE)" -t "$(IMAGE_NAME)" .; else docker build --platform "$(TARGET_PLATFORM)" -t "$(IMAGE_NAME)" .; fi; \
	else \
		if [ -n "$(PYTHON_BASE)" ]; then docker build --build-arg "PYTHON_BASE=$(PYTHON_BASE)" -t "$(IMAGE_NAME)" .; else docker build -t "$(IMAGE_NAME)" .; fi; \
	fi

train-run:
	@SCENARIO="$(SCENARIO)" IMAGE_NAME="$(IMAGE_NAME)" sh scripts/run_training.sh

train-score:
	@SCENARIO="$(SCENARIO)" sh scripts/score_training.sh

train-test: train-run train-score

clean:
	@rm -rf .local-output
