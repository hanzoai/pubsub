// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// DefaultK8sLabelKey is the pod label managed by Quasar HA so Service/pubsub
	// routes strictly to the fenced Quasar primary (hanzo.ai/pubsub-role=primary).
	DefaultK8sLabelKey = "hanzo.ai/pubsub-role"

	defaultSATokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultSACAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultK8sAPIBase  = "https://kubernetes.default.svc"
)

// PodRoleLabeler patches this pod's role label via the Kubernetes API using
// only the Go standard library and the pod's mounted service account token.
type PodRoleLabeler struct {
	apiBase   string
	namespace string
	podName   string
	labelKey  string
	tokenPath string
	client    *http.Client
	logger    *slog.Logger
}

// PodRoleLabelerConfig configures a PodRoleLabeler.
type PodRoleLabelerConfig struct {
	APIBase   string
	Namespace string
	PodName   string
	LabelKey  string
	TokenPath string
	CAPath    string
	Client    *http.Client
	Logger    *slog.Logger
}

// NewPodRoleLabeler builds a PodRoleLabeler if pod metadata and credentials
// are available. Returns nil, nil when not running in Kubernetes (POD_NAME or
// POD_NAMESPACE empty).
func NewPodRoleLabeler(cfg PodRoleLabelerConfig) (*PodRoleLabeler, error) {
	podName := strings.TrimSpace(cfg.PodName)
	namespace := strings.TrimSpace(cfg.Namespace)
	if podName == "" || namespace == "" {
		return nil, nil
	}
	labelKey := strings.TrimSpace(cfg.LabelKey)
	if labelKey == "" {
		labelKey = DefaultK8sLabelKey
	}
	apiBase := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if apiBase == "" {
		apiBase = defaultK8sAPIBase
	}
	tokenPath := strings.TrimSpace(cfg.TokenPath)
	if tokenPath == "" {
		tokenPath = defaultSATokenPath
	}
	caPath := strings.TrimSpace(cfg.CAPath)
	if caPath == "" {
		caPath = defaultSACAPath
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	client := cfg.Client
	if client == nil {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("quasarha: read k8s CA %s: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("quasarha: parse k8s CA %s", caPath)
		}
		client = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		}
	}

	return &PodRoleLabeler{
		apiBase:   apiBase,
		namespace: namespace,
		podName:   podName,
		labelKey:  labelKey,
		tokenPath: tokenPath,
		client:    client,
		logger:    logger,
	}, nil
}

// SetRole patches this pod's role label (e.g. "primary", "standby", "demoted").
func (l *PodRoleLabeler) SetRole(ctx context.Context, role string) error {
	if l == nil {
		return nil
	}
	tokBytes, err := os.ReadFile(l.tokenPath)
	if err != nil {
		return fmt.Errorf("quasarha: read service account token: %w", err)
	}
	token := strings.TrimSpace(string(tokBytes))
	if token == "" {
		return fmt.Errorf("quasarha: empty service account token")
	}

	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"labels": map[string]string{
				l.labelKey: role,
			},
		},
	})
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s", l.apiBase, l.namespace, l.podName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/merge-patch+json")

	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("quasarha: patch pod role label: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("quasarha: patch pod role label HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// RunReconcileLoop periodically reconciles the pod's role label with sup.Status()
// so label state never drifts even after transient API errors.
func (l *PodRoleLabeler) RunReconcileLoop(ctx context.Context, sup *Supervisor, interval time.Duration) {
	if l == nil || sup == nil {
		return
	}
	if interval <= 0 {
		interval = 10 * time.Second
	}
	reconcile := func() {
		role := "standby"
		if sup.IsPrimary() {
			role = "primary"
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := l.SetRole(rctx, role); err != nil {
			l.logger.Warn("quasarha: periodic pod role label sync failed", "role", role, "error", err)
		}
	}
	reconcile()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcile()
		}
	}
}
