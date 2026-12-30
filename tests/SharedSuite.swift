import Foundation

struct SharedSuite: Decodable {
    struct MatchCase: Decodable {
        let id: String
        let pattern: String
        let ip: String
        let domains: [String]
        let ports: String
        let port: Int
        let proto: String
        let expect: Bool
    }
    struct PriorityCase: Decodable {
        struct RuleItem: Decodable {
            let hosts: String
            let ports: String
            let proto: String
            let action: String
            let enabled: Bool
        }
        struct Sample: Decodable {
            let ip: String
            let domains: [String]
            let port: Int
            let proto: String
        }
        let id: String
        let rules: [RuleItem]
        let sample: Sample
        let expectRule: Int
        let expectAction: String
    }
    struct ChainValidationCase: Decodable {
        let id: String
        let proxies: [String]
        let hops: [String]
        let expectValid: Bool
    }
    struct FallbackCase: Decodable {
        let id: String
        let fallbackPolicy: String
        let ruleAction: String
        let proxyId: String?
        let proxies: [String]
        let proto: String
        let expectRoute: String
    }
    let matchCases: [MatchCase]
    let priorityCases: [PriorityCase]
    let chainValidationCases: [ChainValidationCase]?
    let fallbackCases: [FallbackCase]?
}
