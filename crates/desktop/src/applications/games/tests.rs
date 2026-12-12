use super::{
    cards::{Card, Patience, Place, Variant},
    chess::{Chess, Color, GameStatus, Piece, Square},
    hearts::Hearts,
    mahjong::Mahjong,
};
use crate::{
    applications::{catalog::resolve, view, AppId, AppState},
    graphics::Surface,
    shell::ShellModel,
    theme::Theme,
};

#[test]
fn each_game_launches_from_games_explorer_and_renders() {
    for id in AppId::GAMES {
        let application = id.application();
        assert_eq!(resolve(application.install_path().unwrap()), Some(id));
        let mut shell = ShellModel::new(Theme::aero());
        shell.refresh_controls(1024, 768);
        let explorer = shell.launch_application(AppId::GamesExplorer);
        let button = view::buttons(
            shell.application(explorer).unwrap(),
            shell.application_body(explorer).unwrap(),
            &shell.application_environment(),
        )
        .into_iter()
        .find(|button| button.command == view::Command::Launch(id))
        .unwrap();
        let r = button.bounds;
        shell.application_pointer(explorer, r.x + 2, r.y + 2, true, true, false);
        let app = shell.applications.iter().find(|app| app.id == id).unwrap();
        assert!(matches!(
            app.state,
            AppState::Game(_) | AppState::Minesweeper(_)
        ));
        let body = shell.application_body(app.window_id).unwrap();
        let mut frame = Surface::new(1024, 768);
        view::draw(
            app,
            &mut frame,
            body,
            &shell.application_environment(),
            |_, _, _, _| {},
        );
        assert_ne!(
            frame.pixel((body.x + 10) as u32, (body.y + 15) as u32),
            Some(0)
        );
        let colors: alloc::collections::BTreeSet<_> = frame.pixels().iter().copied().collect();
        assert!(colors.len() >= 5, "{id:?}");
    }
}

#[test]
fn klondike_stock_cycles_and_can_be_undone() {
    let mut game = Patience::new(Variant::Klondike { draw: 3 }, 7919);
    let initial = game.position.clone();
    for _ in 0..8 {
        game.click(Place::Stock, false);
    }
    assert_eq!(game.position.waste.len(), 24);
    game.click(Place::Stock, false);
    assert_eq!(game.position.stock, initial.stock);
    game.undo();
    assert_eq!(game.position.waste.len(), 24);
    for _ in 0..8 {
        game.undo();
    }
    assert_eq!(game.position, initial);
}

#[test]
fn freecell_rejects_runs_exceeding_available_temporary_slots() {
    let mut game = Patience::new(Variant::FreeCell, 11);
    let p = &mut game.position;
    p.cells = [Some(Card(0)); 4];
    p.columns[0].cards = alloc::vec![Card(8), Card(20)];
    p.columns[1].cards = alloc::vec![Card(22)];
    let from = Place::Column(0, 0);
    let into = Place::Column(1, 0);
    assert!(!game.move_to(from, into));
    game.position.cells[0] = None;
    assert!(game.move_to(from, into));
    assert_eq!(
        game.position.columns[1].cards,
        [Card(22), Card(8), Card(20)]
    );
    game.undo();
    assert_eq!(game.position.columns[0].cards, [Card(8), Card(20)]);
}

#[test]
fn spider_completes_only_a_same_suit_run_and_restores_it_on_undo() {
    let mut game = Patience::new(Variant::Spider { suits: 4 }, 9);
    let p = &mut game.position;
    p.columns[0].cards = alloc::vec![Card(0)];
    p.columns[0].hidden = 0;
    p.columns[1].cards = (1..13).rev().map(Card).collect();
    p.columns[1].hidden = 0;
    assert!(game.move_to(Place::Column(0, 0), Place::Column(1, 11)));
    assert_eq!(game.position.completed, [Card(12)]);
    assert!(game.position.columns[1].cards.is_empty());
    game.undo();
    assert_eq!(game.position.columns[1].cards.len(), 12);
    game.position.columns[0].cards[0] = Card(13);
    assert!(game.move_to(Place::Column(0, 0), Place::Column(1, 11)));
    assert!(game.position.completed.is_empty());
}

#[test]
fn hearts_reaches_match_scoring_through_all_four_pass_directions() {
    for seed in 1..16 {
        let mut game = Hearts::new(seed);
        for _ in 0..1024 {
            if game.passing() {
                let pass = game.hands[0][..3].to_vec();
                for card in pass {
                    game.card(card);
                }
                game.pass_cards();
                assert_eq!(
                    game.hands[0].len()
                        + usize::from(game.trick.iter().any(|(seat, _)| *seat == 0)),
                    13
                );
            } else if game.match_over {
                assert!(game.scores.iter().any(|score| *score >= 100));
                assert_eq!(game.points.iter().sum::<u16>(), 26);
                break;
            } else if game.finished || game.ready_for_trick {
                game.next();
            } else {
                let card = game.hands[0]
                    .iter()
                    .copied()
                    .find(|card| game.legal(0, *card))
                    .unwrap();
                assert_eq!(game.turn, 0);
                game.card(card);
            }
        }
        assert!(game.match_over);
    }
}

#[test]
fn chess_supports_castling_en_passant_promotion_and_checkmate() {
    let mut game = Chess::new(false);
    for (from, to) in [
        (Square::E2, Square::E4),
        (Square::A7, Square::A6),
        (Square::E4, Square::E5),
        (Square::D7, Square::D5),
        (Square::E5, Square::D6),
    ] {
        game.click(from);
        game.click(to);
    }
    assert_eq!(game.board.piece_on(Square::D6), Some(Piece::Pawn));
    assert_eq!(game.board.piece_on(Square::D5), None);
    game.undo();
    assert_eq!(game.board.piece_on(Square::D5), Some(Piece::Pawn));
    game.board = "r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1".parse().unwrap();
    game.click(Square::E1);
    game.click(Square::G1);
    assert_eq!(game.board.piece_on(Square::F1), Some(Piece::Rook));
    assert_eq!(game.board.piece_on(Square::G1), Some(Piece::King));
    game.board = "7k/P7/8/8/8/8/8/7K w - - 0 1".parse().unwrap();
    game.click(Square::A7);
    game.click(Square::A8);
    assert!(game.promotion.is_some());
    game.promote(Piece::Rook);
    assert_eq!(game.board.piece_on(Square::A8), Some(Piece::Rook));
    game.board = "7k/5Q2/6K1/8/8/8/8/8 w - - 0 1".parse().unwrap();
    game.click(Square::F7);
    game.click(Square::G7);
    assert_eq!(game.board.side_to_move(), Color::Black);
    assert_eq!(game.status(), GameStatus::Won);
}

#[test]
fn mahjong_deals_144_tiles_and_undo_restores_a_free_pair() {
    for seed in 1..16 {
        let mut game = Mahjong::new(seed);
        assert_eq!(game.tiles.len(), 144);
        let (a, b) = game.matching_pair().unwrap();
        assert!(game.open(a) && game.open(b));
        game.click(a);
        game.click(b);
        assert!(game.tiles[a].removed && game.tiles[b].removed);
        game.undo();
        assert!(game.open(a) && game.open(b));
    }
}
