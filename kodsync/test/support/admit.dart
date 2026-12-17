import 'package:kodsync/kodsync.dart';

/// The digits step once [member] answered, run one side after the other: the
/// joiner reveals its nonce and stops waiting, then the member computes the
/// digits. Run in turn, so no poll loop spins while the other side needs the
/// event loop. Nothing is admitted; [JoinOffer] keeps its digits, so a later
/// [Kodsync.waitForWelcome] only collects the welcome.
Future<String> revealOffer(
  Kodsync member,
  OfferApproval approval,
  Kodsync joiner,
  JoinOffer offer,
) async {
  var revealed = false;
  await joiner.waitForWelcome(
    offer,
    cancelled: () => revealed,
    onDigits: (_) => revealed = true,
  );
  return member.confirmationDigits(approval);
}

/// The rest of a join once [member] answered, in the order an app runs it:
/// the digits, the member's admission once the person compared them, then the
/// joiner's welcome. Returns the welcome and the member's digits.
Future<(IncomingWelcome?, String)> admitOffer(
  Kodsync member,
  OfferApproval approval,
  Kodsync joiner,
  JoinOffer offer,
) async {
  final digits = await revealOffer(member, approval, joiner, offer);
  await member.admitDevice(approval);
  return (await joiner.waitForWelcome(offer), digits);
}
