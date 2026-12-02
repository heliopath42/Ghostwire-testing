package database

import (
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

func normalizePolicy(p Policy) Policy {
	if p.PolicyId == "" {
		p.PolicyId = p.PolicyID
	}
	if p.SenderId == "" {
		p.SenderId = p.SenderID
	}
	if p.ReceiverId == "" {
		p.ReceiverId = p.ReceiverID
	}
	p.PolicyID, p.SenderID, p.ReceiverID = p.PolicyId, p.SenderId, p.ReceiverId
	if p.PolicyType == "" {
		p.PolicyType = "allow"
	}
	if p.Priority == 0 {
		p.Priority = 100
	}
	if p.CreatedTimestamp.IsZero() {
		p.CreatedTimestamp = time.Now().UTC()
	}
	if p.UpdatedTimestamp.IsZero() {
		p.UpdatedTimestamp = p.CreatedTimestamp
	}
	return p
}

func validatePolicy(p Policy) error {
	p = normalizePolicy(p)
	if p.PolicyType != "allow" && p.PolicyType != "block" {
		return errors.New("policyType can only be 'allow' or 'block'")
	}
	if !validPolicyEntityType(p.SenderType) || !validPolicyEntityType(p.ReceiverType) {
		return errors.New("policy source and destination types must be group, user, or device")
	}
	if strings.TrimSpace(p.PolicyName) == "" || strings.TrimSpace(p.SenderId) == "" || strings.TrimSpace(p.ReceiverId) == "" {
		return errors.New("policy name, source, and destination are required")
	}
	if p.Port < 0 || p.Port > 65535 {
		return errors.New("policy port must be between 0 and 65535")
	}
	if p.Protocol != "" && p.Protocol != "tcp" && p.Protocol != "udp" {
		return errors.New("policy protocol must be tcp or udp")
	}
	return nil
}

func validPolicyEntityType(value string) bool {
	return value == "group" || value == "user" || value == "device"
}

// CreatePolicy is kept as the existing coordination API used by earlier
// callers. Its legacy shape creates an allow policy with default priority.
func CreatePolicy(name, description, senderType, senderID, receiverType, receiverID string, active bool, createdBy string) (Policy, error) {
	return CreatePolicyWithAction(Policy{
		PolicyType: "allow", PolicyName: name, PolicyDesc: description,
		SenderType: senderType, SenderId: senderID,
		ReceiverType: receiverType, ReceiverId: receiverID,
		Active: active, CreatedBy: createdBy,
	})
}

// CreatePolicyWithAction persists the extended access-policy shape used by
// the central evaluator and its tests.
func CreatePolicyWithAction(policy Policy) (Policy, error) {
	policy = normalizePolicy(policy)
	if err := validatePolicy(policy); err != nil {
		return Policy{}, err
	}
	if policy.PolicyId == "" {
		policy.PolicyId = uuid.NewString()
	}
	err := gorm.G[Policy](db).Create(ctx, &policy)
	if err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func GetPolicy(policyID string) (Policy, error) {
	p, err := gorm.G[Policy](db).Where("policyId = ?", policyID).Take(ctx)
	if err != nil {
		return Policy{}, normalizeNotFound(err)
	}
	return normalizePolicy(p), nil
}

func ListPolicies() ([]Policy, error) {
	policies, err := gorm.G[Policy](db).Order("priority ASC, policyId ASC").Find(ctx)
	if err != nil {
		return nil, err
	}
	for i := range policies {
		policies[i] = normalizePolicy(policies[i])
	}
	return policies, nil
}

func UpdatePolicy(policyID string, updated Policy) error {
	updated = normalizePolicy(updated)
	if err := validatePolicy(updated); err != nil {
		return err
	}
	values := map[string]any{
		"policyType":       updated.PolicyType,
		"policyName":       updated.PolicyName,
		"policyDesc":       updated.PolicyDesc,
		"senderType":       updated.SenderType,
		"senderId":         updated.SenderId,
		"receiverType":     updated.ReceiverType,
		"receiverId":       updated.ReceiverId,
		"bidirectional":    updated.Bidirectional,
		"active":           updated.Active,
		"priority":         updated.Priority,
		"protocol":         updated.Protocol,
		"port":             updated.Port,
		"updatedTimestamp": time.Now().UTC(),
	}
	result := db.WithContext(ctx).Model(&Policy{}).Where("policyId = ?", policyID).Updates(values)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func DeletePolicy(policyID string) (int, error) {
	return gorm.G[Policy](db).Where("policyId = ?", policyID).Delete(ctx)
}
