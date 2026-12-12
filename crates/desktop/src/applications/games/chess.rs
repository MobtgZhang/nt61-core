use alloc::vec::Vec;
use cozy_chess::{Board, File, Move};
pub use cozy_chess::{Color, GameStatus, Piece, Square};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Chess {
    pub board: Board,
    pub selected: Option<Square>,
    pub promotion: Option<(Square, Square)>,
    pub computer: bool,
    history: Vec<Board>,
}

impl Chess {
    pub fn new(computer: bool) -> Self {
        Self {
            board: Board::default(),
            selected: None,
            promotion: None,
            computer,
            history: Vec::new(),
        }
    }

    pub fn status(&self) -> GameStatus {
        let status = self.board.status();
        if status != GameStatus::Ongoing {
            return status;
        }
        let hash = self.board.hash();
        if self
            .history
            .iter()
            .rev()
            .take(self.board.halfmove_clock() as usize)
            .filter(|board| board.hash() == hash)
            .take(2)
            .count()
            == 2
        {
            return GameStatus::Drawn;
        }
        let minor = self.board.pieces(Piece::Knight) | self.board.pieces(Piece::Bishop);
        if self.board.occupied().len() <= 3
            && (self.board.occupied() & !self.board.pieces(Piece::King)) == minor
        {
            return GameStatus::Drawn;
        }
        GameStatus::Ongoing
    }

    fn destination(&self, from: Square, to: Square) -> Square {
        if self.board.piece_on(from) == Some(Piece::King)
            && from.file() == File::E
            && from.rank() == to.rank()
        {
            match to.file() {
                File::C
                    if self
                        .board
                        .castle_rights(self.board.side_to_move())
                        .long
                        .is_some() =>
                {
                    return Square::new(File::A, to.rank())
                }
                File::G
                    if self
                        .board
                        .castle_rights(self.board.side_to_move())
                        .short
                        .is_some() =>
                {
                    return Square::new(File::H, to.rank())
                }
                _ => {}
            }
        }
        to
    }

    pub fn click(&mut self, square: Square) {
        if self.status() != GameStatus::Ongoing || self.promotion.is_some() {
            return;
        }
        if let Some(from) = self.selected.take() {
            let to = self.destination(from, square);
            let mv = Move {
                from,
                to,
                promotion: None,
            };
            if self.board.is_legal(mv) {
                self.play(mv);
                return;
            }
            if self.board.is_legal(Move {
                promotion: Some(Piece::Queen),
                ..mv
            }) {
                self.promotion = Some((from, to));
                return;
            }
        }
        if self.board.color_on(square) == Some(self.board.side_to_move()) {
            self.selected = Some(square);
        }
    }

    pub fn promote(&mut self, piece: Piece) {
        if let Some((from, to)) = self.promotion.take() {
            self.play(Move {
                from,
                to,
                promotion: Some(piece),
            });
        }
    }

    fn play(&mut self, mv: Move) {
        self.history.push(self.board.clone());
        self.board.play(mv);
        if self.computer && self.status() == GameStatus::Ongoing {
            let mut best = None;
            self.board.generate_moves(|moves| {
                for mv in moves {
                    let mut next = self.board.clone();
                    next.play_unchecked(mv);
                    let score =
                        -Self::search(&next, 2, -32_000, best.map_or(32_000, |(score, _)| -score));
                    if best.is_none_or(|(previous, _)| score > previous) {
                        best = Some((score, mv));
                    }
                }
                false
            });
            if let Some((_, reply)) = best {
                self.history.push(self.board.clone());
                self.board.play_unchecked(reply);
            }
        }
    }

    fn search(board: &Board, depth: u8, mut alpha: i32, beta: i32) -> i32 {
        match board.status() {
            GameStatus::Won => return -30_000 - i32::from(depth),
            GameStatus::Drawn => return 0,
            GameStatus::Ongoing => {}
        }
        if depth == 0 {
            let ours = board.colors(board.side_to_move());
            return [
                (Piece::Pawn, 100),
                (Piece::Knight, 320),
                (Piece::Bishop, 330),
                (Piece::Rook, 500),
                (Piece::Queen, 900),
            ]
            .into_iter()
            .map(|(piece, value)| {
                let pieces = board.pieces(piece);
                ((pieces & ours).len() as i32 - (pieces & !ours).len() as i32) * value
            })
            .sum();
        }
        board.generate_moves(|moves| {
            for mv in moves {
                let mut next = board.clone();
                next.play_unchecked(mv);
                alpha = alpha.max(-Self::search(&next, depth - 1, -beta, -alpha));
                if alpha >= beta {
                    return true;
                }
            }
            false
        });
        alpha
    }

    pub fn undo(&mut self) {
        if let Some(previous) = self.history.pop() {
            self.board = previous;
            if self.computer && self.board.side_to_move() == Color::Black {
                self.board = self.history.pop().unwrap();
            }
        }
        self.selected = None;
        self.promotion = None;
    }
}
