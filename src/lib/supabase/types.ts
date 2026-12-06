export type Json =
  | string
  | number
  | boolean
  | null
  | { [key: string]: Json | undefined }
  | Json[];

export type ScanInputType =
  | "text"
  | "url"
  | "image"
  | "qr"
  | "audio"
  | "apk"
  | "pdf";

export type RiskLevel =
  | "SAFE"
  | "SUSPICIOUS"
  | "HIGH_RISK_SCAM"
  | "CRITICAL_EMERGENCY";

export type SynthIdStatus =
  | "NOT_APPLICABLE"
  | "SYNTHID_DETECTED"
  | "C2PA_VERIFIED"
  | "NO_WATERMARK_INCONCLUSIVE"
  | "CONTEXT_MISMATCH_SYNTHETIC";

export type ThreatIndicatorType =
  | "url"
  | "domain"
  | "upi_vpa"
  | "phone"
  | "apk_permission"
  | "script"
  | "other";

export interface Database {
  public: {
    Tables: {
      scans: {
        Row: {
          id: string;
          user_id: string;
          input_type: ScanInputType;
          masked_payload: string;
          risk_level: RiskLevel;
          risk_score: number;
          scam_category: string | null;
          agent_trace_json: Json;
          red_flags_json: Json;
          explanation_en: string;
          explanation_ta: string;
          explanation_hi: string;
          synthid_status: SynthIdStatus;
          latency_ms: number;
          created_at: string;
        };
        Insert: {
          id?: string;
          user_id?: string;
          input_type: ScanInputType;
          masked_payload: string;
          risk_level: RiskLevel;
          risk_score: number;
          scam_category?: string | null;
          agent_trace_json?: Json;
          red_flags_json?: Json;
          explanation_en?: string;
          explanation_ta?: string;
          explanation_hi?: string;
          synthid_status?: SynthIdStatus;
          latency_ms?: number;
          created_at?: string;
        };
        Update: {
          id?: string;
          user_id?: string;
          input_type?: ScanInputType;
          masked_payload?: string;
          risk_level?: RiskLevel;
          risk_score?: number;
          scam_category?: string | null;
          agent_trace_json?: Json;
          red_flags_json?: Json;
          explanation_en?: string;
          explanation_ta?: string;
          explanation_hi?: string;
          synthid_status?: SynthIdStatus;
          latency_ms?: number;
          created_at?: string;
        };
        Relationships: [];
      };
      retroactive_watches: {
        Row: {
          id: string;
          scan_id: string;
          user_id: string;
          target_url: string;
          initial_verdict: RiskLevel;
          current_verdict: RiskLevel;
          watch_expires_at: string;
          last_checked_at: string | null;
          alert_sent: boolean;
        };
        Insert: {
          id?: string;
          scan_id: string;
          user_id?: string;
          target_url: string;
          initial_verdict: RiskLevel;
          current_verdict: RiskLevel;
          watch_expires_at: string;
          last_checked_at?: string | null;
          alert_sent?: boolean;
        };
        Update: {
          id?: string;
          scan_id?: string;
          user_id?: string;
          target_url?: string;
          initial_verdict?: RiskLevel;
          current_verdict?: RiskLevel;
          watch_expires_at?: string;
          last_checked_at?: string | null;
          alert_sent?: boolean;
        };
        Relationships: [
          {
            foreignKeyName: "retroactive_watches_scan_id_fkey";
            columns: ["scan_id"];
            isOneToOne: false;
            referencedRelation: "scans";
            referencedColumns: ["id"];
          },
        ];
      };
      family_guardians: {
        Row: {
          id: string;
          user_id: string;
          guardian_name: string;
          guardian_contact: string;
          fcm_token: string | null;
          alert_threshold: number;
        };
        Insert: {
          id?: string;
          user_id: string;
          guardian_name: string;
          guardian_contact: string;
          fcm_token?: string | null;
          alert_threshold?: number;
        };
        Update: {
          id?: string;
          user_id?: string;
          guardian_name?: string;
          guardian_contact?: string;
          fcm_token?: string | null;
          alert_threshold?: number;
        };
        Relationships: [];
      };
      community_threats: {
        Row: {
          id: string;
          category: string;
          sanitized_pattern: string;
          indicator_type: ThreatIndicatorType;
          risk_level: RiskLevel;
          report_count: number;
          updated_at: string;
        };
        Insert: {
          id?: string;
          category: string;
          sanitized_pattern: string;
          indicator_type: ThreatIndicatorType;
          risk_level: RiskLevel;
          report_count?: number;
          updated_at?: string;
        };
        Update: {
          id?: string;
          category?: string;
          sanitized_pattern?: string;
          indicator_type?: ThreatIndicatorType;
          risk_level?: RiskLevel;
          report_count?: number;
          updated_at?: string;
        };
        Relationships: [];
      };
    };
    Views: Record<string, never>;
    Functions: Record<string, never>;
    Enums: Record<string, never>;
    CompositeTypes: Record<string, never>;
  };
}
