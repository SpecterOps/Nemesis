package s3client

import (
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Options.Auth values (the S3_AUTH setting)
const (
	AuthStatic = "static"
	AuthIAM    = "iam"
)

// stsTimeout bounds one AssumeRoleWithWebIdentity call
const stsTimeout = 30 * time.Second

var (
	awsRegion       = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+$`)
	sessionNameJunk = regexp.MustCompile(`[^\w+=,.@-]`)
)

// newCredentials returns the credentials that sign every S3 request. No error message holds a setting's value.
func newCredentials(opts Options) (*credentials.Credentials, error) {
	switch opts.Auth {
	case "", AuthStatic:
		if opts.AccessKey == "" || opts.SecretKey == "" {
			return nil, errors.New("S3_AUTH=static needs S3_ACCESS_KEY and S3_SECRET_KEY")
		}
		return credentials.NewStaticV4(opts.AccessKey, opts.SecretKey, ""), nil
	case AuthIAM:
		provider, err := webIdentityProvider(opts)
		if err != nil {
			return nil, err
		}
		return credentials.New(provider), nil
	default:
		return nil, errors.New("S3_AUTH must be static or iam")
	}
}

// webIdentityProvider assumes opts.RoleARN with the web identity token EKS projects into the pod (IRSA). The
// credentials refresh when 80% of their lifetime has passed, re-reading the token file each time (kubelet rotates
// it). STS is called directly, through neither the storage proxy nor HTTP(S)_PROXY: it is reached through a VPC
// endpoint.
//
// minio-go's IAM provider is used with its web identity settings filled in: with a token file set it never falls
// back to the instance metadata service (the node's role), and unlike a bare STSWebIdentity it takes a session name.
func webIdentityProvider(opts Options) (*credentials.IAM, error) {
	if opts.WebIdentityTokenFile == "" {
		return nil, errors.New("S3_AUTH=iam needs AWS_WEB_IDENTITY_TOKEN_FILE")
	}
	if opts.RoleARN == "" {
		return nil, errors.New("S3_AUTH=iam needs AWS_ROLE_ARN")
	}
	endpoint := opts.stsEndpoint
	if endpoint == "" {
		var err error
		if endpoint, err = stsEndpoint(opts.STSRegion); err != nil {
			return nil, err
		}
	}
	client, err := stsHTTPClient(strings.HasPrefix(endpoint, "https://"))
	if err != nil {
		return nil, err
	}
	provider := &credentials.IAM{Client: client, Endpoint: endpoint}
	provider.EKSIdentity.TokenFile = opts.WebIdentityTokenFile
	provider.EKSIdentity.RoleARN = opts.RoleARN
	provider.EKSIdentity.RoleSessionName = roleSessionName()
	return provider, nil
}

// stsEndpoint is the regional STS endpoint of region (AWS_STS_REGIONAL_ENDPOINTS=regional; there is no global
// fallback).
func stsEndpoint(region string) (string, error) {
	if region == "" {
		return "", errors.New("S3_AUTH=iam needs AWS_REGION (for the regional STS endpoint)")
	}
	if !awsRegion.MatchString(region) {
		return "", errors.New("AWS_REGION is not an AWS region name")
	}
	if strings.HasPrefix(region, "cn-") {
		return "https://sts." + region + ".amazonaws.com.cn", nil
	}
	return "https://sts." + region + ".amazonaws.com", nil
}

// stsHTTPClient connects to STS directly: never through a proxy. TLS is verified against the same roots as storage
// (the system pool plus SSL_CERT_FILE).
func stsHTTPClient(secure bool) (*http.Client, error) {
	transport, err := minio.DefaultTransport(secure)
	if err != nil {
		return nil, err
	}
	transport.Proxy = nil
	return &http.Client{Transport: transport, Timeout: stsTimeout}, nil
}

// roleSessionName names the assumed-role session after the service and its pod (CloudTrail shows it). STS allows
// 2 to 64 characters of [\w+=,.@-]. AWS_ROLE_SESSION_NAME, if set, takes precedence (minio-go reads it).
func roleSessionName() string {
	name := "titus-scanner"
	if host, err := os.Hostname(); err == nil && host != "" {
		name += "-" + sessionNameJunk.ReplaceAllString(host, "-")
	}
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}
