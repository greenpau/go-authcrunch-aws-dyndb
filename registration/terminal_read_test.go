package registration

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func TestRegistrationMissingProofReconcilesCompletedLedger(t *testing.T) {
	w, f, _ := openUnitWorkflow(t)
	checkKnownPeerCompletion(t, w, func(key dynamo.Key, complete func() error) *Workflow {
		f.Before(func(operation string, request []byte) (int, any) {
			if operation == "GetItem" && strings.Contains(string(request), key.ID) {
				if err := complete(); err != nil {
					return testunit.Failure(http.StatusInternalServerError, "InternalServerError")
				}
			}
			return 0, nil
		})
		return w
	})
}

func checkKnownPeerCompletion(t *testing.T, direct *Workflow, open func(dynamo.Key, func() error) *Workflow) {
	t.Helper()
	ctx := t.Context()
	id := strings.Repeat("z", 64)
	if err := direct.AddRegistrationEntry(id, dataFor("zoe")); err != nil {
		t.Fatal("add registration", err)
	}
	key := direct.key(id)
	claimed, err := direct.claim(ctx, key, id, testCode)
	if err != nil {
		t.Fatal("claim registration", err)
	}
	_, err = direct.store.CreateEnrollment(ctx, claimed.Enrollment, &identitystore.Account{
		Username: claimed.Username, Email: claimed.Email, Roles: []string{"authp/user"},
	}, claimed.Password)
	if err != nil {
		t.Fatal("commit account-side phase", err)
	}

	reads := atomic.Int32{}
	completed := make(chan error, 1)
	contender := open(proofKey(key), func() error {
		if reads.Add(1) != 2 {
			return nil
		}
		// The contender has read the confirming ledger and is about to load
		// its proof for finalization. Complete the registration through an
		// independent operation before allowing the proof read to proceed.
		err := direct.ConfirmRegistration(ctx, id, testCode)
		completed <- err
		return err
	})
	err = contender.ConfirmRegistration(ctx, id, testCode)
	select {
	case peerErr := <-completed:
		if peerErr != nil {
			t.Fatal("peer could not finalize the enrollment", peerErr)
		}
	default:
		t.Fatal("contender did not reach finalization")
	}
	expectError(t, err, ErrDenied)
	if errors.Is(err, ErrCommitUncertain) {
		t.Fatal("known completion was incorrectly reported as uncertain", err)
	}
}

func TestRegistrationClaimFencesProof(t *testing.T) {
	w, f, _ := openUnitWorkflow(t)
	checkClaimRejectsRemovedProof(t, w, func(remove func() error) *Workflow {
		f.Before(func(operation string, _ []byte) (int, any) {
			if operation == "TransactWriteItems" {
				if err := remove(); err != nil {
					return testunit.Failure(http.StatusInternalServerError, "InternalServerError")
				}
			}
			return 0, nil
		})
		return w
	})
}

func checkClaimRejectsRemovedProof(t *testing.T, direct *Workflow, open func(func() error) *Workflow) {
	t.Helper()
	ctx := t.Context()
	id := strings.Repeat("y", 64)
	if err := direct.AddRegistrationEntry(id, dataFor("yvette")); err != nil {
		t.Fatal("add registration", err)
	}
	ledgerKey := direct.key(id)
	proof := proofKey(ledgerKey)
	revision, err := direct.db.Get(ctx, proof, &registrationProof{})
	if err != nil {
		t.Fatal("read pending proof", err)
	}
	var intercepted atomic.Bool
	removed := make(chan error, 1)
	contender := open(func() error {
		if !intercepted.CompareAndSwap(false, true) {
			return nil
		}
		// Remove the proof independently of the ledger, as DynamoDB TTL
		// can do, after the claimant has read it and before its write.
		err := direct.db.Commit(ctx, dynamo.Mutation{Key: proof, Version: revision, Delete: true})
		removed <- err
		return err
	})
	err = contender.ConfirmRegistration(ctx, id, testCode)
	select {
	case removalErr := <-removed:
		if removalErr != nil {
			t.Fatal("could not remove synthetic proof", removalErr)
		}
	default:
		t.Fatal("claimant did not reach the write boundary")
	}
	if account, fetchErr := direct.store.FetchUserData("yvette", "yvette@example.test"); account != nil || !errors.Is(fetchErr, identitystore.ErrDenied) {
		t.Fatal("claim proceeded with a deleted proof", fetchErr)
	}
	expectError(t, err, ErrDenied)
	ledger, _, err := direct.readLedger(ctx, ledgerKey)
	if err != nil || ledger.State != pendingState || ledger.Attempts != 0 {
		t.Fatal("claim altered the ledger without current proof", err)
	}
}
