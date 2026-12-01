package main

import (
	"context"

	"cloud.google.com/go/storage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type BackupReconciler struct {
	client.Client
	kube kubernetes.Interface
}

func (r *BackupReconciler) Reconcile(ctx context.Context, cfg aws.Config, gcs *storage.Client, ns string) error {
	// 1. Kubernetes client-go & controller-runtime calls -> KUBERNETES/{secrets,deployments,configmaps}
	cs, _ := kubernetes.NewForConfig(nil)
	_, _ = cs.CoreV1().Secrets(ns).Get(ctx, "backup-credentials", nil)
	_ = r.List(ctx, &appsv1.DeploymentList{})
	_ = r.Create(ctx, &corev1.ConfigMap{})

	// 2. AWS SDK for Go v2 -> AWS/s3/PutObject
	s3Client := s3.NewFromConfig(cfg)
	_, _ = s3Client.PutObject(ctx, &s3.PutObjectInput{})

	// 3. GCP Cloud Storage for Go -> GCP/storage/NewReader
	_, _ = gcs.Bucket("audit-archive").Object("latest.json").NewReader(ctx)
	return nil
}
