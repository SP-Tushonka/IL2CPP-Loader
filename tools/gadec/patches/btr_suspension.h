#pragma once

// VehicleSuspension registers the BTR's body for physics when it drives off and never unregisters it, so the
// client simulates physics every frame for the rest of the raid. The coroutine that switches the suspension off
// carries an inlined copy of SuspensionOff. The copy is replaced by a call to it and one to UnsupportRigidbody.
inline const CodePatch kBtrSuspension{
	.name = "btr-suspension",
	.type = "VehicleSuspension.<DisableSuspension>d__21",
	.method = "MoveNext",
	.params = "",
	// Enters state -1 after the wait and checks the suspension in rdi for null
	.anchor = "C7 43 10 FF FF FF FF 48 85 FF 0F 84 ?? ?? ?? ??",
	.site = 16,
	.original = "48 8B 4F 20 48 85 C9 0F 84 F3 00 00 00 45 33 C0 0F B6 D0 E8 ?? ?? ?? ?? 48 8B 4F 20",
	// mov rcx, rdi; xor edx, edx; call {0}; mov rcx, [rdi+20h]; xor edx, edx; call {1}; jmp to the exit; nop
	.replacement = "48 8B CF 33 D2 E8 {0} 48 8B 4F 20 33 D2 E8 {1} E9 D9 00 00 00 66 90",
	.expects = {
		{0xEF, "C6 47 50 00", "the inlined copy ends by clearing the enabled flag"},
		{0xF3, "48 8B 5C 24 40 32 C0", "the exit that returns false starts where the jump lands"},
	},
	.targets = {
		{"VehicleSuspension", "SuspensionOff", ""},
		{"PhysicsExtensions.UpdateController", "UnsupportRigidbody", "Rigidbody"},
	},
};
