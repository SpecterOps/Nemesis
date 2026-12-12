package models

// The result published on the output topic. It mirrors common.models.TitusEnrichmentResult in the Python services
// (file-enrichment stores it as is); field names and string values must match that model.

// TitusModuleName is the module name Titus results and findings are stored under.
const TitusModuleName = "titus"

// ValidationStatus is the outcome of validating a matched secret.
type ValidationStatus string

const (
	ValidationValid        ValidationStatus = "valid"
	ValidationInvalid      ValidationStatus = "invalid"
	ValidationUndetermined ValidationStatus = "undetermined"
)

// FindingCategory mirrors common.models.FindingCategory (only the values Titus uses).
type FindingCategory string

const FindingCategoryCredential FindingCategory = "credential"

// FindingOrigin mirrors common.models.FindingOrigin (only the values Titus uses).
type FindingOrigin string

const FindingOriginEnrichmentModule FindingOrigin = "enrichment_module"

// FindingSummaryType is the display type of a finding's markdown summary.
const FindingSummaryType = "finding_summary"

// FindingSummaryMetadata holds a finding's markdown summary.
type FindingSummaryMetadata struct {
	Summary string `json:"summary"`
}

// FindingSummary is one display object of a finding (common.models.FileObject of type "finding_summary").
type FindingSummary struct {
	Type     string                 `json:"type"`
	Metadata FindingSummaryMetadata `json:"metadata"`
}

// TitusFindingRawData is a Titus finding's raw data: the match it was made from.
type TitusFindingRawData struct {
	Match MatchInfo `json:"match"`
}

// TitusFinding is a finding made from one match (common.models.Finding).
type TitusFinding struct {
	Category    FindingCategory     `json:"category"`
	FindingName string              `json:"finding_name"`
	OriginType  FindingOrigin       `json:"origin_type"`
	OriginName  string              `json:"origin_name"`
	ObjectID    string              `json:"object_id"`
	Severity    int                 `json:"severity"`
	RawData     TitusFindingRawData `json:"raw_data"`
	Data        []FindingSummary    `json:"data"`
}

// TitusResults is the stored enrichment result: every match (expired JWTs included) and the scan statistics.
type TitusResults struct {
	Matches []MatchInfo `json:"matches"`
	Stats   ScanStats   `json:"stats"`
}

// TitusEnrichmentResult is what the scanner publishes for each scanned file.
type TitusEnrichmentResult struct {
	ObjectID string `json:"object_id"`
	// ProjectID echoes the input's project id: every pub/sub message carries its project's id
	ProjectID  string         `json:"project_id"`
	ModuleName string         `json:"module_name"`
	WorkflowID string         `json:"workflow_id"`
	Results    TitusResults   `json:"results"`
	Findings   []TitusFinding `json:"findings"`
}
