package media

import "time"

// Media profiles are the single control plane for the media-lifecycle
// platform (see docs/architecture/media-lifecycle-platform.md). ONE profile
// per media use-case, defined here in kielo-shared and imported by every
// service (upload-api, processor, cms, content-service, user-service, the
// lifecycle worker). A profile carries: storage layout, the variant set the
// processor must render, access class, retention/lifecycle, GDPR class, and
// alerting — so adding a use-case is a profile entry, not edits across an
// enum + a storage registry + per-MIME processor branches.
//
// Profile DEFINITIONS live in code (reviewed/audited). The numeric KNOBS
// (retention days, alert lookahead) are intended to be overridable via env
// set by Terraform, so ops can retune retention without a logic redeploy —
// the override layer is applied by the consuming service, not here.

// AccessClass is a storage target: it decides which bucket a profile's
// assets live in, and so how they can be read (Delivery mints the URLs).
// See docs/architecture/media-platform-access-and-storage.md.
type AccessClass string

const (
	// AccessPublic: the public media bucket, served unsigned by the CDN.
	// Content the app shows to anyone (and, by decision 2026-10-08, avatars).
	AccessPublic AccessClass = "public"
	// AccessSignedCDN: a private bucket the CDN serves only for a request
	// signed with the CDN key. Only for media whose URLs the server builds.
	AccessSignedCDN AccessClass = "signed_cdn"
	// AccessPrivate: a private bucket with no CDN; services read it.
	AccessPrivate AccessClass = "private"
)

// VariantSpec declares one rendition the processor should produce. The set is
// per-profile (per use-case), not inferred from MIME type alone.
type VariantSpec struct {
	Name     string // "main" | "preview" | "thumb" | "mobile"
	MaxWidth int    // 0 = keep source width
	// MaxShortSide (mp4 only) caps the SHORT side of the frame, preserving
	// orientation: 720 means 1280x720 for landscape AND 720x1280 for portrait.
	// (Capping a portrait 1080x1920 reel's *height* at 720 is what produced
	// the blurry 406x720 rendition — docs/ktv-video-pipeline.md §5.)
	// 0 = processor default height cap (legacy behavior).
	MaxShortSide int
	MaxFps       int    // mp4 only: frame-rate cap; 0 = keep source fps
	Quality      int    // codec quality (webp/mp3/CRF for mp4); 0 = processor default
	Format       string // "webp" | "jpeg" (images) | "mp3" | "mp4"; "" = keep source
}

// RetentionPolicy is a profile's lifecycle contract — the single source of
// truth for when media is deleted. ALL business deletion (TTL expiry, orphan
// sweep, owner-delete cascade) is enforced by the lifecycle reconciler against
// these fields, NOT by GCS object-lifecycle rules. GCS rules in Terraform are
// demoted to two reference-blind jobs only: the temp-upload safety-net (delete
// abandoned signed-URL bytes) and ColdlineAfter cost tiering (a storage-class
// transition, never a delete). Encoding retention as a dumb GCS age rule is
// what previously hard-deleted live article media; the reconciler is
// reference-aware and audited, so it owns deletion.
type RetentionPolicy struct {
	TTL                 time.Duration // 0 = keep indefinitely
	ColdlineAfter       time.Duration // 0 = no storage-class transition (cost only, not deletion)
	DeleteOnOwnerDelete bool          // cascade when the owning entity is deleted
	OrphanGrace         time.Duration // reap if uploaded but never linked past this (0 = never reap orphans)
}

// GDPRClass declares whether a profile's media is personal data and how it is
// erased on a data-subject deletion request.
type GDPRClass struct {
	ContainsPII bool
	// SubjectFrom names how subject_user_id is derived: "owner" (the owning
	// entity is the user), "uploader" (the uploader is the subject), or
	// "none" (not personal data).
	SubjectFrom         string
	ErasureSLA          time.Duration // max request→purge time for compliance
	DedupAcrossSubjects bool          // MUST be false for PII (no cross-subject hash dedup)
}

// AlertPolicy configures upcoming-lifecycle alerts for designated profiles.
type AlertPolicy struct {
	Enabled       bool
	LookaheadDays int      // warn this many days before TTL-driven deletion
	Channels      []string // "discord:alerts" | "email:compliance" (a label on the alert log line; Cloud Monitoring routes it)
	AlertOnDelete bool     // page if any delete is attempted (legal-hold-grade)
}

// videoPosterVariant is the one still a video asset has: the reel poster
// shown full-screen while HLS loads, and the card art in grids. 720 px keeps
// the full-screen poster under 2x upscale on 1080p phones; at webp quality 80
// that is ~50 KB, a fraction of one HLS segment.
var videoPosterVariant = VariantSpec{Name: "preview", MaxWidth: 720, Quality: 80, Format: "webp"}

// MediaProfile is one media use-case's complete policy.
type MediaProfile struct {
	Key             string
	EntityType      EntityType // back-compat bridge to the legacy enum until retired
	PathPrefix      string     // base prefix; owner/media segments appended per flags
	IncludeOwnerID  bool
	IncludeEntityID bool
	AllowedMimes    []string // empty = any
	MaxUploadBytes  int64    // reject uploads declared larger than this; 0 = service default cap
	// AttachmentRole is the media_attachments.role written for this profile's
	// uploads ("" = "primary"). Distinct roles let owners carry several
	// attachment kinds (avatar vs transcript on a user) and detach one kind
	// without touching the others.
	AttachmentRole string
	Variants       []VariantSpec
	// SkipOriginalArchive suppresses the processor's unconditional archival of
	// the full-resolution source as variant "original". Default false = archive.
	SkipOriginalArchive bool
	// DisableHashDedup prevents two owners from sharing one mutable storage
	// location. Use it for assets that are relocated into an owner-specific
	// path after upload; a shared media_id cannot be relocated for both owners.
	DisableHashDedup bool
	// PassThrough keeps the upload's exact bytes: the processor archives the
	// original and renders nothing, whatever the MIME type. For media whose
	// checksum is part of a contract (store listing images).
	PassThrough   bool
	Access        AccessClass
	Retention     RetentionPolicy
	GDPR          GDPRClass
	Alerts        AlertPolicy
	LegalHoldable bool
}

const (
	day = 24 * time.Hour
	mib = int64(1) << 20
	gib = int64(1) << 30
)

// profiles is the canonical registry. Keys are stable wire identifiers used in
// the upload contract + media_assets.profile column.
//
// NOTE on retention/GDPR numbers: TTL + ErasureSLA values for PII profiles are
// legal/compliance decisions — the values below are conservative placeholders
// flagged in the RFC's "open decisions". Override per env via Terraform vars.
var profiles = map[string]MediaProfile{
	"user-avatar": {
		Key: "user-avatar", EntityType: EntityTypeUserAvatar,
		PathPrefix: "user-assets", IncludeOwnerID: true,
		AllowedMimes:   []string{"image/jpeg", "image/png", "image/webp"},
		MaxUploadBytes: 10 * mib,
		AttachmentRole: "avatar",
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 256, Format: "webp"},
			{Name: "preview", MaxWidth: 96, Format: "webp"},
		},
		Access:    AccessPublic,
		Retention: RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 7 * day},
		GDPR:      GDPRClass{ContainsPII: true, SubjectFrom: "owner", ErasureSLA: 30 * day, DedupAcrossSubjects: false},
	},
	"article-thumbnail": {
		Key: "article-thumbnail", EntityType: EntityTypeArticleThumbnail,
		PathPrefix: "articles", IncludeEntityID: true,
		AllowedMimes:   []string{"image/jpeg", "image/png", "image/webp"},
		MaxUploadBytes: 25 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1200, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		Access: AccessPublic,
		// Articles are re-scraped daily — media is ephemeral. 30d TTL (reaped by
		// the reconciler, replacing the old blind GCS articles/ age-delete).
		Retention: RetentionPolicy{TTL: 30 * day, DeleteOnOwnerDelete: true, OrphanGrace: 7 * day},
		GDPR:      GDPRClass{ContainsPII: false, SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"article-content": {
		Key: "article-content", EntityType: EntityTypeArticleContent,
		PathPrefix: "articles", IncludeEntityID: true,
		MaxUploadBytes: 64 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1200, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		Access: AccessPublic,
		// Ephemeral (daily re-scrape): 30d TTL, reconciler-reaped.
		Retention: RetentionPolicy{TTL: 30 * day, DeleteOnOwnerDelete: true, OrphanGrace: 7 * day},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"kielotv-video": {
		Key: "kielotv-video", EntityType: EntityTypeKieloTVVideo,
		PathPrefix: "kielotv", IncludeEntityID: true,
		MaxUploadBytes: 4 * gib,
		// No "main" transcode: the toolbox-produced original IS the deliverable
		// for large screens. "hls" is the primary playback variant — an
		// adaptive ladder (processor-owned tiers, capped master for
		// constrained devices) whose master playlist is served PATH-STYLE
		// (StreamingVariantURLForRequest) so relative segment URIs resolve.
		// The HLS ladder includes a capped <=720p master for constrained
		// devices. content-service still reads legacy mobile/main renditions as
		// fallbacks, but new assets do not render a separate mobile.mp4: a
		// successful HLS job always returns HLS, making that extra encode
		// unreachable on the serving path. Unbackfilled rows retain their
		// existing progressive variants.
		Variants: []VariantSpec{
			videoPosterVariant,
			{Name: "hls", Format: "hls"},
		},
		Access:    AccessPublic,
		Retention: RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"kielotv-thumbnail": {
		Key: "kielotv-thumbnail", EntityType: EntityTypeKieloTVThumbnail,
		PathPrefix: "kielotv", IncludeEntityID: true,
		MaxUploadBytes: 25 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1200, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		Access:    AccessPublic,
		Retention: RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"kielotv-carousel": {
		Key: "kielotv-carousel", EntityType: EntityTypeKieloTVCarousel,
		PathPrefix: "kielotv", IncludeEntityID: true,
		MaxUploadBytes: 25 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1200, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		Access:    AccessPublic,
		Retention: RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"kielotv-workflow-variant": {
		// Toolbox-produced KTV workflow variant videos (cms ktv_workflow_handler
		// uploads with related_entity_type "KTVWorkflowVariant" — no legacy
		// EntityType const; resolved via the alias table). Like kielotv-video,
		// the toolbox output IS the deliverable: no main transcode.
		Key:              "kielotv-workflow-variant",
		DisableHashDedup: true,
		PathPrefix:       "kielotv", IncludeEntityID: true,
		MaxUploadBytes: 4 * gib,
		Variants: []VariantSpec{
			videoPosterVariant,
			{Name: "hls", Format: "hls"},
		},
		Access:    AccessPublic,
		Retention: RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"app-asset": {
		// Platform-owned media shipped to app clients by stable slug (intro
		// video, onboarding clips, …), uploaded from the admin UI and
		// resolved via content-service GET /api/v3/app-assets/{slug}
		// (slug = original filename base). Replaces loose objects hand-placed
		// in the bucket (assets/kielo-intro.mp4) that no lifecycle, rendition,
		// or serving policy could reach. Video-only until the image processor
		// learns to skip video-format specs.
		Key:            "app-asset",
		PathPrefix:     "app-assets",
		AllowedMimes:   []string{"video/mp4", "video/quicktime", "video/webm"},
		MaxUploadBytes: 2 * gib,
		Variants: []VariantSpec{
			videoPosterVariant,
			{Name: "hls", Format: "hls"},
		},
		Access: AccessPublic,
		// Keep indefinitely; never orphan-reap — app assets are referenced by
		// shipped clients via slug, not by DB links the reconciler can see.
		Retention: RetentionPolicy{},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"social-post-video": {
		// Videos an admin uploads for a social post (admin → Growth → Social posts,
		// T-khanh-pey). Buffer fetches the post's video from a public URL, so the
		// "main" rendition is a progressive H.264/AAC mp4 (iPhone HEVC .mov
		// normalized) on the public bucket, with a poster frame for the calendar.
		// Kept indefinitely: a scheduled or published post links to it.
		Key:            "social-post-video",
		PathPrefix:     "social-posts",
		AllowedMimes:   []string{"video/mp4", "video/quicktime"},
		MaxUploadBytes: 250 * mib,
		Variants: []VariantSpec{
			{Name: "preview", MaxWidth: 540, Format: "webp"},
			{Name: "main", MaxShortSide: 1080, MaxFps: 30, Format: "mp4"},
		},
		Access:    AccessPublic,
		Retention: RetentionPolicy{},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"social-post-image": {
		// Slides of a social carousel (Instagram carousel, TikTok photo post) and the
		// stills of its slideshow video. An admin may drop any common image; the
		// processor renders "main" as a JPEG (GIF: first frame) because Instagram
		// takes JPEG only, and it is served publicly for Buffer to fetch.
		Key:        "social-post-image",
		PathPrefix: "social-posts/images",
		AllowedMimes: []string{
			"image/jpeg", "image/png", "image/webp", "image/heic", "image/heif",
			"image/heic-sequence", "image/heif-sequence", "image/gif", "image/avif", "image/tiff", "image/bmp",
		},
		MaxUploadBytes: 30 * mib,
		Variants:       []VariantSpec{{Name: "main", Format: "jpeg"}},
		Access:         AccessPublic,
		Retention:      RetentionPolicy{},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"social-post-audio": {
		// The sound of a social carousel's slideshow video, mixed in by the KTV
		// toolbox. Kept as uploaded; the toolbox's ffmpeg reads any of these.
		Key:            "social-post-audio",
		PathPrefix:     "social-posts/audio",
		AllowedMimes:   []string{"audio/mpeg", "audio/mp4", "audio/x-m4a", "audio/aac", "audio/wav", "audio/x-wav"},
		MaxUploadBytes: 50 * mib,
		PassThrough:    true,
		Access:         AccessPublic,
		Retention:      RetentionPolicy{},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"kielotv-audio": {
		Key: "kielotv-audio", EntityType: EntityTypeKieloTVAudio,
		PathPrefix: "kielotv", IncludeEntityID: true,
		MaxUploadBytes: 200 * mib,
		Access:         AccessPublic,
		Retention:      RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"base-word-audio": {
		Key: "base-word-audio", EntityType: EntityTypeBaseWordAudio,
		PathPrefix: "tts/base-words", IncludeEntityID: true,
		MaxUploadBytes: 100 * mib,
		Access:         AccessPublic,
		Retention:      RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"paragraph-audio": {
		Key: "paragraph-audio", EntityType: EntityTypeParagraphAudio,
		PathPrefix: "tts/paragraphs", IncludeEntityID: true,
		MaxUploadBytes: 100 * mib,
		Access:         AccessPublic,
		// tts/paragraphs already COLDLINE-tiers at 30d via GCS (cost only).
		Retention: RetentionPolicy{ColdlineAfter: 30 * day, DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:      GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"roadmap-step-audio": {
		Key: "roadmap-step-audio", EntityType: EntityTypeRoadmapLessonStepAudio,
		PathPrefix: "tts/roadmap-steps", IncludeEntityID: true,
		MaxUploadBytes: 100 * mib,
		Access:         AccessPublic,
		Retention:      RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"voice-agent-avatar": {
		Key: "voice-agent-avatar",
		// convo.voice_agents.avatar_media_id; avatar_url is the display copy.
		PathPrefix: "voice-agents", IncludeEntityID: true,
		AllowedMimes:   []string{"image/jpeg", "image/png", "image/webp"},
		MaxUploadBytes: 10 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 512, Format: "webp"},
			{Name: "preview", MaxWidth: 128, Format: "webp"},
		},
		AttachmentRole: "avatar",
		Access:         AccessPublic,
		Retention:      RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"convo-scenario-image": {
		Key: "convo-scenario-image",
		// Juka scene art: a scenario's thumbnail (and its setting's scene
		// image / agent avatar override), formerly raw assets/juka-thumbnails
		// URLs in convo.scenarios.
		PathPrefix: "convo-scenarios", IncludeEntityID: true,
		AllowedMimes:   []string{"image/jpeg", "image/png", "image/webp"},
		MaxUploadBytes: 25 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1024, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		AttachmentRole: "thumbnail",
		Access:         AccessPublic,
		Retention:      RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"curriculum-thumbnail": {
		Key: "curriculum-thumbnail",
		// klearn_<lang> tracks/levels/chapters/roadmap lessons
		// thumbnail_media_id; thumbnail_url is the display copy.
		PathPrefix: "curriculum", IncludeEntityID: true,
		AllowedMimes:   []string{"image/jpeg", "image/png", "image/webp"},
		MaxUploadBytes: 25 * mib,
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1200, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		AttachmentRole: "thumbnail",
		Access:         AccessPublic,
		Retention:      RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: 14 * day},
		GDPR:           GDPRClass{SubjectFrom: "none", DedupAcrossSubjects: true},
	},
	"support-attachment": {
		Key: "support-attachment",
		// Support-chat (feedback thread) attachments: screenshots a user sends
		// with a bug report, or images support staff send back. Owner = the
		// feedback message row (users.feedback_messages). User-uploaded
		// screenshots routinely contain personal data → PII with the uploader
		// as data subject; erased with the account. Legal-holdable: support
		// threads can become dispute evidence.
		PathPrefix: "support", IncludeOwnerID: true,
		AllowedMimes:   []string{"image/jpeg", "image/png", "image/webp"},
		MaxUploadBytes: 25 * mib,
		AttachmentRole: "attachment",
		Variants: []VariantSpec{
			{Name: "main", MaxWidth: 1600, Format: "webp"},
			{Name: "preview", MaxWidth: 300, Format: "webp"},
		},
		Access:        AccessSignedCDN,
		Retention:     RetentionPolicy{TTL: 365 * day, DeleteOnOwnerDelete: true, OrphanGrace: 7 * day},
		GDPR:          GDPRClass{ContainsPII: true, SubjectFrom: "uploader", ErasureSLA: 30 * day, DedupAcrossSubjects: false},
		LegalHoldable: true,
	},
	"convo-transcript": {
		Key: "convo-transcript", EntityType: EntityTypeConvoTranscript,
		// "conversations" matches the live legacy-registry layout so the prefix
		// stays continuous across the registry→profile migration.
		PathPrefix: "conversations", IncludeOwnerID: true,
		MaxUploadBytes: 500 * mib,
		AttachmentRole: "transcript",
		Access:         AccessPrivate,
		// User conversation data = PII. TTL + erasure are compliance-driven.
		Retention:     RetentionPolicy{TTL: 365 * day, DeleteOnOwnerDelete: true, OrphanGrace: 7 * day},
		GDPR:          GDPRClass{ContainsPII: true, SubjectFrom: "owner", ErasureSLA: 30 * day, DedupAcrossSubjects: false},
		Alerts:        AlertPolicy{Enabled: true, LookaheadDays: 7, Channels: []string{"discord:alerts"}},
		LegalHoldable: true,
	},
	"convo-review": {
		Key: "convo-review", EntityType: EntityTypeConvoReview,
		PathPrefix: "conversations", IncludeOwnerID: true,
		MaxUploadBytes: 500 * mib,
		AttachmentRole: "review",
		Access:         AccessPrivate,
		Retention:      RetentionPolicy{TTL: 365 * day, DeleteOnOwnerDelete: true, OrphanGrace: 7 * day},
		GDPR:           GDPRClass{ContainsPII: true, SubjectFrom: "owner", ErasureSLA: 30 * day, DedupAcrossSubjects: false},
		Alerts:         AlertPolicy{Enabled: true, LookaheadDays: 7, Channels: []string{"discord:alerts"}},
		LegalHoldable:  true,
	},
	// Store screenshot builder (#325). Owner = cms.store_screenshot_sets; the CMS
	// uploads with no owner and attaches only after its own row commits, so an
	// upload whose row never lands, or an export a re-upload replaced, is an
	// orphan the reconciler reaps. Pass-through: the stores' checksums (ASC MD5,
	// Play sha256) must match the bytes the CMS validated. Unreleased marketing
	// material, hence private.
	"store-listing-source": {
		Key:              "store-listing-source",
		PathPrefix:       "store-listing/sources",
		AllowedMimes:     []string{"image/png", "image/jpeg", "font/woff2", "font/woff", "font/ttf", "font/otf"},
		MaxUploadBytes:   20 * mib,
		AttachmentRole:   "source",
		PassThrough:      true,
		DisableHashDedup: true,
		Access:           AccessPrivate,
		Retention:        RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: day},
		GDPR:             GDPRClass{SubjectFrom: "none"},
	},
	"store-listing-export": {
		Key:              "store-listing-export",
		PathPrefix:       "store-listing/exports",
		AllowedMimes:     []string{"image/png", "image/jpeg"},
		MaxUploadBytes:   20 * mib,
		AttachmentRole:   "export",
		PassThrough:      true,
		DisableHashDedup: true,
		Access:           AccessPrivate,
		Retention:        RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: day},
		GDPR:             GDPRClass{SubjectFrom: "none"},
	},
	// KTV video editor (docs/architecture/ktv-video-editor.md). The toolbox
	// derives a 540p seek-friendly proxy and a thumbnail sprite from each
	// clip source; the admin browser plays them directly, so the bytes are
	// kept as rendered (no HLS, no webp) and served from the public bucket
	// like the KTV videos they derive from. The CMS uploads with no owner and
	// attaches to the KieloTVVideo before recording the id; a proxy whose
	// source leaves the edit document is detached and reaped a day later.
	// They can always be rendered again, so nothing here is precious.
	"kielotv-edit-proxy": {
		Key:              "kielotv-edit-proxy",
		PathPrefix:       "kielotv/edit-proxies",
		IncludeEntityID:  true,
		AllowedMimes:     []string{"video/mp4"},
		MaxUploadBytes:   1 * gib,
		AttachmentRole:   "edit-proxy",
		PassThrough:      true,
		DisableHashDedup: true,
		Access:           AccessPublic,
		Retention:        RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: day},
		GDPR:             GDPRClass{SubjectFrom: "none"},
	},
	"kielotv-edit-sprite": {
		Key:              "kielotv-edit-sprite",
		PathPrefix:       "kielotv/edit-proxies",
		IncludeEntityID:  true,
		AllowedMimes:     []string{"image/jpeg"},
		MaxUploadBytes:   50 * mib,
		AttachmentRole:   "edit-sprite",
		PassThrough:      true,
		DisableHashDedup: true,
		Access:           AccessPublic,
		Retention:        RetentionPolicy{DeleteOnOwnerDelete: true, OrphanGrace: day},
		GDPR:             GDPRClass{SubjectFrom: "none"},
	},
}

// Profiles returns the registry (read-only snapshot reference).
func Profiles() map[string]MediaProfile { return profiles }

// ProfileFor returns the profile by key.
func ProfileFor(key string) (MediaProfile, bool) {
	p, ok := profiles[key]
	return p, ok
}

// ProfileForEntityType bridges the legacy EntityType enum to a profile during
// migration. Returns false for entity types not yet mapped.
func ProfileForEntityType(t EntityType) (MediaProfile, bool) {
	for _, p := range profiles {
		if p.EntityType != "" && p.EntityType == t {
			return p, true
		}
	}
	return MediaProfile{}, false
}

// relatedEntityAliases maps free-form related_entity_type wire strings (from
// clients whose upload request predates the explicit `profile` field) onto
// profile keys. Server-side inference so lifecycle/GDPR stamping doesn't
// depend on every client remembering to send `profile`.
var relatedEntityAliases = map[string]string{
	"support-attachment": "support-attachment",
	"FeedbackMessage":    "support-attachment",
	"KTVWorkflowVariant": "kielotv-workflow-variant",
	"AppAsset":           "app-asset",
	"SocialPost":         "social-post-video",
}

// ProfileForRelatedEntity resolves a profile from a related_entity_type wire
// string: first via the legacy EntityType bridge, then via the alias table.
// Use when an upload request carries no explicit profile key.
func ProfileForRelatedEntity(entityType string) (MediaProfile, bool) {
	if p, ok := ProfileForEntityType(EntityType(entityType)); ok {
		return p, true
	}
	if key, ok := relatedEntityAliases[entityType]; ok {
		return ProfileFor(key)
	}
	return MediaProfile{}, false
}

// ComputeExpiresAt returns the absolute expiry for an asset created at
// createdAt under this profile, or the zero time if the profile keeps media
// indefinitely (TTL == 0). The lifecycle reconciler indexes on this.
func (p MediaProfile) ComputeExpiresAt(createdAt time.Time) time.Time {
	if p.Retention.TTL <= 0 {
		return time.Time{}
	}
	return createdAt.Add(p.Retention.TTL)
}

// SubjectUserID returns the GDPR data-subject user id for an asset created under
// this profile, or "" when the profile is not personal data. Derived from
// GDPRClass.SubjectFrom: "owner" → the owning entity is the user (ownerID),
// "uploader" → the uploader is the subject (uploaderID). The media-upload write
// path stamps this onto media_assets.subject_user_id so the GDPR erasure pass
// can enumerate a subject's media without guessing.
func (p MediaProfile) SubjectUserID(ownerID, uploaderID string) string {
	if !p.GDPR.ContainsPII {
		return ""
	}
	switch p.GDPR.SubjectFrom {
	case "owner":
		return ownerID
	case "uploader":
		return uploaderID
	default:
		return ""
	}
}
